use std::fmt;

/// Counters reported when a capture ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Frames read by yeyo.
    pub captured: u64,
    /// Kernel counters; `None` when reading a file.
    pub kernel: Option<KernelStats>,
}

/// Counters from the kernel for a live capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelStats {
    /// Packets that passed the capture filter.
    pub received: u32,
    /// Packets dropped because the capture buffer was full.
    pub dropped: u32,
    /// Packets dropped by the network interface or its driver.
    pub if_dropped: u32,
}

impl KernelStats {
    pub(super) fn from_pcap(s: pcap::Stat) -> Self {
        KernelStats {
            received: s.received,
            dropped: s.dropped,
            if_dropped: s.if_dropped,
        }
    }
}

impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} captured", self.captured, packets(self.captured))?;
        if let Some(k) = &self.kernel {
            write!(
                f,
                "\n{} {} received by filter",
                k.received,
                packets(k.received.into())
            )?;
            write!(
                f,
                "\n{} {} dropped by kernel",
                k.dropped,
                packets(k.dropped.into())
            )?;
            if k.if_dropped > 0 {
                write!(
                    f,
                    "\n{} {} dropped by interface",
                    k.if_dropped,
                    packets(k.if_dropped.into())
                )?;
            }
        }
        Ok(())
    }
}

fn packets(n: u64) -> &'static str {
    if n == 1 { "packet" } else { "packets" }
}
