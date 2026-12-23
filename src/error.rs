//! The error type shared by every stage.

use std::{fmt, path::PathBuf};

/// A protocol layer, named in parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Ethernet II header.
    Ethernet,
    /// 802.1Q or 802.1ad VLAN tag.
    Vlan,
    /// BSD loopback header.
    Loopback,
    /// Linux cooked capture header.
    Cooked,
    /// ARP message.
    Arp,
    /// IPv4 header.
    Ipv4,
    /// IPv6 fixed header.
    Ipv6,
    /// IPv6 extension header.
    Ipv6Extension,
    /// TCP header.
    Tcp,
    /// UDP header.
    Udp,
    /// ICMP (IPv4) message.
    Icmp,
    /// ICMPv6 message.
    Icmpv6,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Layer::Ethernet => "Ethernet",
            Layer::Vlan => "VLAN",
            Layer::Loopback => "loopback",
            Layer::Cooked => "Linux cooked",
            Layer::Arp => "ARP",
            Layer::Ipv4 => "IPv4",
            Layer::Ipv6 => "IPv6",
            Layer::Ipv6Extension => "IPv6 extension",
            Layer::Tcp => "TCP",
            Layer::Udp => "UDP",
            Layer::Icmp => "ICMP",
            Layer::Icmpv6 => "ICMPv6",
        })
    }
}

/// Every error yeyo reports, from opening a capture to parsing a filter.
///
/// Its `Display` text is the message printed after `yeyo: `.
#[derive(Debug, PartialEq, Eq)]
pub enum YeyoError {
    /// libpcap reported an error.
    Capture(pcap::Error),
    /// The capture's link-layer type (DLT number) isn't one yeyo can parse.
    UnsupportedLinkType(i32),
    /// A header needs more bytes than were captured.
    Truncated {
        /// Layer whose header is cut short.
        layer: Layer,
        /// Bytes the header needs.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
    /// A header holds values that make no sense, such as a wrong version.
    Malformed {
        /// Layer whose header is broken.
        layer: Layer,
        /// What is wrong, worded for the user.
        reason: String,
    },
    /// No interface is up and connected to capture on.
    NoDevice,
    /// A path isn't valid UTF-8, which libpcap requires.
    InvalidPath(PathBuf),
    /// The savefile (`-w`) is the file being read (`-r`).
    SameFile(PathBuf),
    /// The Ctrl+C handler couldn't be installed.
    Signal(String),
    /// A BPF capture filter didn't compile.
    CaptureFilter {
        /// The filter as given.
        expr: String,
        /// libpcap's explanation.
        reason: String,
    },
    /// A capture device couldn't be opened.
    Open {
        /// Interface name.
        device: String,
        /// libpcap's explanation.
        reason: String,
    },
    /// Opening a device needs privileges yeyo doesn't have.
    PermissionDenied {
        /// Interface name.
        device: String,
        /// libpcap's explanation.
        reason: String,
    },
    /// Writing to the terminal or stdout failed.
    Output(String),
    /// A `-Y` display filter is invalid.
    DisplayFilter {
        /// The filter as given.
        expr: String,
        /// Character position of the problem, counting from 1.
        column: usize,
        /// What is wrong.
        reason: String,
    },
    /// A `--keywords` list is invalid; holds what is wrong.
    Keywords(String),
}

impl fmt::Display for YeyoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            YeyoError::Capture(e) => write!(f, "capture failed: {e}"),
            YeyoError::UnsupportedLinkType(link) => {
                write!(f, "unsupported link type {link}")
            }
            YeyoError::Truncated { layer, needed, got } => {
                write!(
                    f,
                    "truncated {layer} header: needed {needed} bytes, got {got}"
                )
            }
            YeyoError::Malformed { layer, reason } => {
                write!(f, "malformed {layer} header: {reason}")
            }
            YeyoError::NoDevice => f.write_str("no capture device found"),
            YeyoError::InvalidPath(path) => {
                write!(f, "path is not valid UTF-8: {}", path.display())
            }
            YeyoError::SameFile(path) => {
                write!(f, "refusing to overwrite the input file {}", path.display())
            }
            YeyoError::Signal(reason) => {
                write!(f, "could not install Ctrl+C handler: {reason}")
            }
            YeyoError::CaptureFilter { expr, reason } => {
                write!(f, "invalid capture filter '{expr}': {reason}")
            }
            YeyoError::Open { device, reason } => {
                write!(f, "cannot open {device}: {reason}")
            }
            YeyoError::PermissionDenied { device, reason } => write!(
                f,
                "cannot open {device}: {reason}\n\
                 hint: capturing needs extra privileges; try running with sudo \
                 (on Windows, as Administrator)"
            ),
            YeyoError::Output(reason) => write!(f, "cannot write output: {reason}"),
            YeyoError::Keywords(reason) => write!(f, "invalid keywords: {reason}"),
            YeyoError::DisplayFilter {
                expr,
                column,
                reason,
            } => {
                let expr: String = expr
                    .chars()
                    // Keep control characters in the expression off the terminal.
                    .map(|c| if c.is_control() { '.' } else { c })
                    .collect();
                write!(
                    f,
                    "invalid display filter '{expr}': column {column}: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for YeyoError {}

impl From<pcap::Error> for YeyoError {
    fn from(e: pcap::Error) -> Self {
        YeyoError::Capture(e)
    }
}
