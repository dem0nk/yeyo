use super::head::Head;
use super::order::{Order, Run, Segment, distance};
use super::{Chunk, Dissected, Message, Piece, is_dns};
use crate::packet::tcp::{TcpFlags, TcpHeader};
use crate::packet::{Endpoints, Packet};
use std::borrow::Cow;
use std::collections::HashMap;

// Each connection has two directions. Bounds memory when a scan opens thousands.
const MAX_FLOWS: usize = 1024;
// Held segments and unfinished messages of all directions together.
const MAX_BUFFERED: usize = 16 * 1024 * 1024;

/// Reassembles TCP streams, one [`Flow`] per direction.
#[derive(Debug, Default)]
pub(super) struct Streams {
    flows: HashMap<Endpoints, Flow>,
    buffered: usize,
    clock: u64,
}

#[derive(Debug)]
struct Flow {
    order: Order,
    head: Head,
    /// Start given by the last SYN, to tell a repeated SYN from a new connection.
    syn: Option<u32>,
    /// A message completed while the other side was sending, for this side's next packet.
    ready: Option<Message>,
    last_active: u64,
}

impl Streams {
    /// Feeds one TCP packet.
    pub(super) fn segment<'a>(
        &mut self,
        endpoints: Endpoints,
        tcp: &TcpHeader,
        packet: &Packet<'a>,
    ) -> Dissected<'a> {
        self.clock += 1;
        let mut chunks = Vec::new();
        let peer = reversed(endpoints);
        if tcp.flags.contains(TcpFlags::ACK) {
            self.with(peer, |flow| {
                let mut runs = Vec::new();
                flow.order.acked(tcp.ack, &mut runs);
                let message = flow.read(runs, None, peer, &mut chunks);
                flow.keep(message);
            });
        }

        let syn = tcp.flags.contains(TcpFlags::SYN);
        // A SYN takes one sequence number; data on it (TCP Fast Open) starts after.
        let seq = tcp.seq.wrapping_add(u32::from(syn));
        let len = packet.payload.len().saturating_add(packet.missing());
        let segment = Segment {
            seq,
            len: u32::try_from(len).unwrap_or(u32::MAX),
            bytes: packet.payload,
        };
        self.prepare(endpoints, segment, syn, &mut chunks);

        let reset = tcp.flags.contains(TcpFlags::RST);
        let fin = tcp.flags.contains(TcpFlags::FIN);
        let message = self.with(endpoints, |flow| {
            flow.head.start_packet();
            let mut runs = Vec::new();
            // Old data is normally a repeat, but a pending message may still need it.
            let wanted = flow
                .head
                .wanted()
                .filter(|&wanted| {
                    distance(segment.seq, wanted) >= 0
                        && (distance(segment.seq, wanted) as usize) < segment.bytes.len()
                        && distance(flow.order.next(), seq.wrapping_add(segment.len)) <= 0
                })
                .and_then(|_| flow.head.data(segment.seq, segment.bytes, false));
            flow.order.add(segment, &mut runs);
            if fin {
                flow.order.fin(seq.wrapping_add(segment.len));
            }
            if reset {
                flow.order.flush(&mut runs);
            }
            let mut message = flow
                .read(runs, Some(packet.payload), endpoints, &mut chunks)
                .or(wanted);
            if fin || reset {
                message = message.or_else(|| flow.head.give_up());
            }
            message.or_else(|| flow.ready.take())
        });
        self.trim(endpoints, &mut chunks);
        Dissected {
            message: message.flatten().unwrap_or(Message::None),
            chunks,
        }
    }

    /// Delivers everything still held, because the capture has ended.
    pub(super) fn finish(&mut self) -> Vec<Chunk<'static>> {
        let mut chunks = Vec::new();
        let mut flows: Vec<(Endpoints, Flow)> = self.flows.drain().collect();
        flows.sort_by_key(|(_, flow)| flow.last_active);
        for (sender, mut flow) in flows {
            flow.flush(sender, &mut chunks);
        }
        self.buffered = 0;
        chunks
    }

    /// Makes sure `endpoints` has a flow that `segment` belongs to, if it needs one.
    fn prepare<'a>(
        &mut self,
        endpoints: Endpoints,
        segment: Segment,
        syn: bool,
        chunks: &mut Vec<Chunk<'a>>,
    ) {
        let known = self.flows.get(&endpoints);
        let order = if syn {
            if known.is_some_and(|flow| flow.syn == Some(segment.seq)) {
                return;
            }
            Order::from_syn(segment.seq)
        } else if segment.len == 0 || known.is_some_and(|flow| !flow.order.is_far(segment.seq)) {
            return;
        } else {
            Order::midway(segment.seq)
        };

        self.remove(endpoints, chunks);
        if self.flows.len() >= MAX_FLOWS {
            let quietest = self
                .flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_active)
                .map(|(key, _)| *key);
            if let Some(quietest) = quietest {
                self.remove(quietest, chunks);
            }
        }
        self.flows.insert(
            endpoints,
            Flow {
                order,
                head: Head::new(is_dns(endpoints.src.port(), endpoints.dst.port())),
                syn: syn.then_some(segment.seq),
                ready: None,
                last_active: self.clock,
            },
        );
    }

    fn remove(&mut self, endpoints: Endpoints, chunks: &mut Vec<Chunk<'_>>) {
        if let Some(mut flow) = self.flows.remove(&endpoints) {
            self.buffered -= flow.buffered();
            flow.flush(endpoints, chunks);
        }
    }

    /// Runs `f` on a flow, keeping the count of buffered bytes right.
    fn with<T>(&mut self, endpoints: Endpoints, f: impl FnOnce(&mut Flow) -> T) -> Option<T> {
        let flow = self.flows.get_mut(&endpoints)?;
        self.buffered -= flow.buffered();
        flow.last_active = self.clock;
        let result = f(flow);
        self.buffered += flow.buffered();
        Some(result)
    }

    /// Stops holding data for this flow when all flows together hold too much.
    fn trim<'a>(&mut self, endpoints: Endpoints, chunks: &mut Vec<Chunk<'a>>) {
        if self.buffered > MAX_BUFFERED {
            self.with(endpoints, |flow| flow.flush(endpoints, chunks));
        }
    }
}

impl Flow {
    fn buffered(&self) -> usize {
        self.order.held_bytes() + self.head.len() + self.ready.as_ref().map_or(0, Message::len)
    }

    /// Turns runs into chunks and returns the first complete message in them.
    fn read<'a>(
        &mut self,
        runs: Vec<Run<'a>>,
        payload: Option<&[u8]>,
        sender: Endpoints,
        chunks: &mut Vec<Chunk<'a>>,
    ) -> Option<Message> {
        let mut found = None;
        for run in runs {
            let piece = match run {
                Run::Data { seq, bytes } => {
                    let whole = matches!(&bytes, Cow::Borrowed(bytes) if payload.is_some_and(|p| p.len() == bytes.len()));
                    let message = self.head.data(seq, &bytes, whole);
                    found = found.or(message);
                    Piece::Data(bytes)
                }
                Run::Gap(len) => {
                    found = found.or_else(|| self.head.give_up());
                    Piece::Gap(len)
                }
            };
            chunks.push(Chunk { sender, piece });
        }
        found
    }

    fn keep(&mut self, message: Option<Message>) {
        // Its text went out with the other side's packet, so all of it is earlier.
        if let Some(message) = message {
            self.ready = Some(message.all_earlier());
        }
    }

    /// Delivers what is held and drops the pending message.
    fn flush<'a>(&mut self, sender: Endpoints, chunks: &mut Vec<Chunk<'a>>) {
        let mut runs = Vec::new();
        self.order.flush(&mut runs);
        let message = self.read(runs, None, sender, chunks);
        let ended = self.head.give_up();
        self.keep(message.or(ended));
    }
}

fn reversed(endpoints: Endpoints) -> Endpoints {
    Endpoints {
        protocol: endpoints.protocol,
        src: endpoints.dst,
        dst: endpoints.src,
    }
}
