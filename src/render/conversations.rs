use super::stream::{Side, Stream};
use crate::packet::tcp::TcpFlags;
use crate::packet::{Endpoints, Packet, Transport};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

// Bounds memory when scanning traffic opens many short-lived connections.
const MAX_CONVERSATIONS: usize = 128;
const PROTO_TCP: u8 = 6;

/// Identifies a conversation in either direction: protocol plus both endpoints, sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    protocol: u8,
    a: SocketAddr,
    b: SocketAddr,
}

impl Key {
    /// Builds the key for a packet's endpoints; both directions give the same key.
    pub fn new(endpoints: Endpoints) -> Self {
        // Sorting the endpoints gives both directions the same key.
        let (a, b) = if endpoints.src <= endpoints.dst {
            (endpoints.src, endpoints.dst)
        } else {
            (endpoints.dst, endpoints.src)
        };
        Self {
            protocol: endpoints.protocol,
            a,
            b,
        }
    }

    /// IP protocol number: 6 for TCP, 17 for UDP.
    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    /// `"TCP"` or `"UDP"`.
    pub fn protocol_name(&self) -> &'static str {
        protocol_name(self.protocol)
    }
}

/// What the stream box is following.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// One connection: one client port to one server port.
    Connection {
        /// The connection's key.
        key: Key,
        /// Client endpoint.
        client: SocketAddr,
        /// Server endpoint.
        server: SocketAddr,
    },
    /// Every connection from one client IP to one server port, including new ones.
    Server {
        /// IP protocol number.
        protocol: u8,
        /// Client address, any port.
        client: IpAddr,
        /// Server endpoint.
        server: SocketAddr,
    },
}

impl Target {
    /// Follows exactly this conversation.
    pub fn connection(key: Key, conversation: &Conversation) -> Self {
        Self::Connection {
            key,
            client: conversation.client,
            server: conversation.server,
        }
    }

    /// Follows every connection from this conversation's client IP to its server.
    pub fn server(key: Key, conversation: &Conversation) -> Self {
        Self::Server {
            protocol: key.protocol,
            client: conversation.client.ip(),
            server: conversation.server,
        }
    }

    /// Whether the conversation with this key is followed.
    pub fn matches(&self, key: &Key) -> bool {
        match *self {
            Self::Connection { key: wanted, .. } => *key == wanted,
            Self::Server {
                protocol,
                client,
                server,
            } => {
                let other = if key.a == server {
                    key.b
                } else if key.b == server {
                    key.a
                } else {
                    return false;
                };
                key.protocol == protocol && other.ip() == client
            }
        }
    }

    /// Which side sent a packet: the server endpoint is the server, any other the client.
    pub fn side(&self, endpoints: &Endpoints) -> Side {
        let server = match *self {
            Self::Connection { server, .. } | Self::Server { server, .. } => server,
        };
        if endpoints.src == server {
            Side::Server
        } else {
            Side::Client
        }
    }
}

/// One conversation: its roles, counters and recent text.
#[derive(Debug)]
pub struct Conversation {
    client: SocketAddr,
    server: SocketAddr,
    packets: u64,
    bytes: u64,
    first_seen: u64,
    last_active: u64,
    stream: Stream,
}

impl Conversation {
    /// The endpoint that opened it: the SYN sender, else the first one seen.
    pub fn client(&self) -> SocketAddr {
        self.client
    }

    /// The other endpoint.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Packets seen.
    pub fn packets(&self) -> u64 {
        self.packets
    }

    /// Bytes seen on the wire.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Recent payload text, up to 64 KiB.
    pub fn stream(&self) -> &Stream {
        &self.stream
    }

    fn side(&self, src: SocketAddr) -> Side {
        if src == self.client {
            Side::Client
        } else {
            Side::Server
        }
    }
}

/// The most recent TCP/UDP conversations, at most 128; the quietest is dropped first.
#[derive(Debug, Default)]
pub struct Conversations {
    map: HashMap<Key, Conversation>,
    clock: u64,
}

impl Conversations {
    /// Counts a TCP or UDP packet in its conversation; [`append`](Self::append) adds its text.
    ///
    /// Returns the conversation key and the sender's side, or `None` for packets
    /// without ports.
    pub fn record(&mut self, packet: &Packet<'_>, len: u32) -> Option<(Key, Side)> {
        let endpoints = packet.endpoints()?;
        let key = Key::new(endpoints);
        if !self.map.contains_key(&key) && self.map.len() >= MAX_CONVERSATIONS {
            self.evict_quietest();
        }
        self.clock += 1;
        let clock = self.clock;
        let conversation = self.map.entry(key).or_insert_with(|| {
            let (client, server) = roles(packet, endpoints);
            Conversation {
                client,
                server,
                packets: 0,
                bytes: 0,
                first_seen: clock,
                last_active: 0,
                stream: Stream::default(),
            }
        });
        conversation.packets += 1;
        conversation.bytes += u64::from(len);
        conversation.last_active = clock;
        let side = conversation.side(endpoints.src);
        Some((key, side))
    }

    /// Appends text a sender's stream released later, without counting a packet.
    ///
    /// Returns the conversation key and the sender's side, or `None` if the
    /// conversation is no longer kept.
    pub fn append(&mut self, sender: Endpoints, text: &str) -> Option<(Key, Side)> {
        let key = Key::new(sender);
        let conversation = self.map.get_mut(&key)?;
        let side = conversation.side(sender.src);
        conversation.stream.push(Some(side), text.to_string());
        Some((key, side))
    }

    /// The conversation with this key, if it is still kept.
    pub fn get(&self, key: &Key) -> Option<&Conversation> {
        self.map.get(key)
    }

    /// Keys of all conversations, most recently active first.
    pub fn recent(&self) -> Vec<Key> {
        let mut entries: Vec<(&Key, &Conversation)> = self.map.iter().collect();
        entries.sort_by_key(|(_, conversation)| std::cmp::Reverse(conversation.last_active));
        entries.into_iter().map(|(key, _)| *key).collect()
    }

    /// Conversations a target follows, oldest first.
    pub fn matching(&self, target: &Target) -> Vec<&Conversation> {
        let mut found: Vec<&Conversation> = self
            .map
            .iter()
            .filter(|(key, _)| target.matches(key))
            .map(|(_, conversation)| conversation)
            .collect();
        found.sort_by_key(|conversation| conversation.first_seen);
        found
    }

    /// Number of conversations kept.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether no conversation is kept.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn evict_quietest(&mut self) {
        let quietest = self
            .map
            .iter()
            .min_by_key(|(_, conversation)| conversation.last_active)
            .map(|(key, _)| *key);
        if let Some(key) = quietest {
            self.map.remove(&key);
        }
    }
}

fn roles(packet: &Packet<'_>, endpoints: Endpoints) -> (SocketAddr, SocketAddr) {
    match &packet.transport {
        Some(Transport::Tcp(tcp))
            // A SYN+ACK comes from the server. Otherwise the first sender is assumed to be the
            // client, which is right for any conversation seen from its start.
            if tcp.flags.contains(TcpFlags::SYN) && tcp.flags.contains(TcpFlags::ACK) =>
        {
            (endpoints.dst, endpoints.src)
        }
        _ => (endpoints.src, endpoints.dst),
    }
}

pub(super) fn protocol_name(protocol: u8) -> &'static str {
    if protocol == PROTO_TCP { "TCP" } else { "UDP" }
}
