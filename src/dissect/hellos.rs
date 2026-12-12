use super::tls::{ClientHello, MAX_HELLO_LEN, Scan, scan};
use crate::packet::tcp::{TcpFlags, TcpHeader};
use crate::packet::{Endpoints, Packet, Transport};
use std::collections::HashMap;

// Bounds memory when traffic opens many connections at once.
const MAX_FLOWS: usize = 256;
// The largest hello plus room for the record headers of a hello split into records.
const MAX_BUFFERED: usize = MAX_HELLO_LEN + 2 * 1024;
// A hello of a few KiB takes two or three segments; many more means it isn't one.
const MAX_SEGMENTS: u8 = 16;
// Half the sequence space: a segment further ahead than this is really behind.
const HALF_SEQ: u32 = 1 << 31;

/// Joins ClientHellos split across TCP segments, one per client-to-server direction.
#[derive(Debug, Default)]
pub(super) struct Hellos {
    flows: HashMap<Endpoints, Pending>,
    clock: u64,
}

/// The start of one direction's stream, held until it holds a ClientHello.
#[derive(Debug)]
struct Pending {
    /// Sequence number of `data[0]`.
    base: u32,
    /// Bytes from `base` with no gaps.
    data: Vec<u8>,
    /// Segments that arrived ahead of a gap, by offset from `base`.
    ahead: Vec<(usize, Vec<u8>)>,
    segments: u8,
    born: u64,
}

impl Hellos {
    /// Feeds one packet; returns a ClientHello when this packet completes one.
    pub(super) fn segment(&mut self, packet: &Packet<'_>) -> Option<ClientHello> {
        let (Some(Transport::Tcp(tcp)), Some(endpoints)) = (&packet.transport, packet.endpoints())
        else {
            return None;
        };
        self.clock += 1;
        let found = self.data(endpoints, tcp, packet.payload);
        if tcp.flags.contains(TcpFlags::FIN) || tcp.flags.contains(TcpFlags::RST) {
            self.flows.remove(&endpoints);
        }
        found
    }

    fn data(
        &mut self,
        endpoints: Endpoints,
        tcp: &TcpHeader,
        payload: &[u8],
    ) -> Option<ClientHello> {
        let syn = tcp.flags.contains(TcpFlags::SYN);
        // A SYN takes one sequence number; data on it (TCP Fast Open) starts after.
        let seq = if syn {
            tcp.seq.wrapping_add(1)
        } else {
            tcp.seq
        };
        if syn && !tcp.flags.contains(TcpFlags::ACK) {
            // Knowing where the client's data starts lets segments that arrive out
            // of order be placed, even before the first one.
            self.insert(endpoints, Pending::new(seq));
        }
        if payload.is_empty() {
            return None;
        }

        let Some(pending) = self.flows.get_mut(&endpoints) else {
            return match scan(payload) {
                Scan::Done(hello) => Some(hello),
                Scan::More => {
                    let mut pending = Pending::new(seq);
                    pending.add(seq, payload);
                    self.insert(endpoints, pending);
                    None
                }
                Scan::Not => None,
            };
        };
        let result = if pending.add(seq, payload) {
            scan(&pending.data)
        } else {
            Scan::Not
        };
        match result {
            Scan::More => None,
            Scan::Done(hello) => {
                self.flows.remove(&endpoints);
                Some(hello)
            }
            Scan::Not => {
                self.flows.remove(&endpoints);
                None
            }
        }
    }

    fn insert(&mut self, endpoints: Endpoints, mut pending: Pending) {
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&endpoints) {
            let oldest = self
                .flows
                .iter()
                .min_by_key(|(_, pending)| pending.born)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.flows.remove(&oldest);
            }
        }
        pending.born = self.clock;
        self.flows.insert(endpoints, pending);
    }
}

impl Pending {
    fn new(base: u32) -> Self {
        Pending {
            base,
            data: Vec::new(),
            ahead: Vec::new(),
            segments: 0,
            born: 0,
        }
    }

    /// Places a segment; false once the stream is too long or too scattered to be a hello.
    fn add(&mut self, seq: u32, payload: &[u8]) -> bool {
        self.segments += 1;
        if self.segments > MAX_SEGMENTS {
            return false;
        }
        let offset = seq.wrapping_sub(self.base);
        let placed = if offset >= HALF_SEQ {
            // Starts before `base`: keep only the part from `base` on, if any.
            let behind = self.base.wrapping_sub(seq) as usize;
            behind >= payload.len() || self.place(0, &payload[behind..])
        } else {
            self.place(offset as usize, payload)
        };
        placed
            && self.data.len()
                + self
                    .ahead
                    .iter()
                    .map(|(_, bytes)| bytes.len())
                    .sum::<usize>()
                <= MAX_BUFFERED
    }

    /// Places bytes that start `offset` bytes after `base`; false if they're too far
    /// ahead to ever join.
    fn place(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if offset > MAX_BUFFERED {
            return false;
        }
        if offset > self.data.len() {
            self.ahead.push((offset, bytes.to_vec()));
            return true;
        }
        self.extend(offset, bytes);
        // Segments that were waiting on this gap may now join, in any order.
        while let Some(i) = self
            .ahead
            .iter()
            .position(|(offset, _)| *offset <= self.data.len())
        {
            let (offset, bytes) = self.ahead.swap_remove(i);
            self.extend(offset, &bytes);
        }
        true
    }

    /// Appends the part of `bytes`, which start at `offset`, beyond what's held.
    fn extend(&mut self, offset: usize, bytes: &[u8]) {
        let held = self.data.len() - offset;
        if held < bytes.len() {
            self.data.extend_from_slice(&bytes[held..]);
        }
    }
}
