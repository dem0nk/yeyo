//! TCP headers and flags.

use crate::error::{Layer, YeyoError};

const MIN_HEADER_LEN: usize = 20;

/// The 8 TCP flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// No more data from the sender.
    pub const FIN: TcpFlags = TcpFlags(0x01);
    /// Synchronize sequence numbers: opens a connection.
    pub const SYN: TcpFlags = TcpFlags(0x02);
    /// Reset the connection.
    pub const RST: TcpFlags = TcpFlags(0x04);
    /// Push buffered data to the application.
    pub const PSH: TcpFlags = TcpFlags(0x08);
    /// The acknowledgment number is valid.
    pub const ACK: TcpFlags = TcpFlags(0x10);
    /// The urgent pointer is valid.
    pub const URG: TcpFlags = TcpFlags(0x20);
    /// ECN echo.
    pub const ECE: TcpFlags = TcpFlags(0x40);
    /// Congestion window reduced.
    pub const CWR: TcpFlags = TcpFlags(0x80);

    /// Whether every bit of `flag` is set.
    pub fn contains(self, flag: TcpFlags) -> bool {
        self.0 & flag.0 == flag.0
    }

    /// The raw flag byte.
    pub fn bits(self) -> u8 {
        self.0
    }
}

/// A TCP header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Header length in bytes, including options (20-60).
    pub header_len: usize,
    /// Flag bits.
    pub flags: TcpFlags,
    /// Receive window.
    pub window: u16,
    /// Checksum as sent; not verified.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent_pointer: u16,
}

impl TcpHeader {
    /// Parses a TCP header and skips its options.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header or its options are cut short,
    /// [`YeyoError::Malformed`] for a header length under 20.
    pub fn parse(bytes: &[u8]) -> Result<TcpHeader, YeyoError> {
        let header = Self::parse_fixed(bytes)?;
        if bytes.len() < header.header_len {
            return Err(YeyoError::Truncated {
                layer: Layer::Tcp,
                needed: header.header_len,
                got: bytes.len(),
            });
        }
        Ok(header)
    }

    // Reads the 20 fixed bytes only, for headers whose options were cut off.
    pub(crate) fn parse_fixed(bytes: &[u8]) -> Result<TcpHeader, YeyoError> {
        if bytes.len() < MIN_HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Tcp,
                needed: MIN_HEADER_LEN,
                got: bytes.len(),
            });
        }

        let header_len = (bytes[12] >> 4) as usize * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(YeyoError::Malformed {
                layer: Layer::Tcp,
                reason: format!("header length {header_len}, minimum {MIN_HEADER_LEN}"),
            });
        }
        Ok(TcpHeader {
            src_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            dst_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            seq: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            ack: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            header_len,
            flags: TcpFlags(bytes[13]),
            window: u16::from_be_bytes([bytes[14], bytes[15]]),
            checksum: u16::from_be_bytes([bytes[16], bytes[17]]),
            urgent_pointer: u16::from_be_bytes([bytes[18], bytes[19]]),
        })
    }
}
