use super::escape_byte;

const RECORD_HEADER_LEN: usize = 5;
const CONTENT_HANDSHAKE: u8 = 22;
const VERSION_MAJOR: u8 = 3;
// TLS 1.3 is 3.4; anything later isn't a version yeyo knows.
const MAX_VERSION_MINOR: u8 = 4;
// The largest record a peer may send unencrypted (RFC 8446, section 5.1).
const MAX_RECORD_LEN: usize = 16 * 1024;
const HANDSHAKE_HEADER_LEN: usize = 4;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
// Real ClientHellos, even with post-quantum key shares, are a few KiB; this
// bounds what a hostile stream can make yeyo buffer.
pub(super) const MAX_HELLO_LEN: usize = 16 * 1024;
const RANDOM_LEN: usize = 32;
const MAX_SESSION_ID_LEN: usize = 32;
const EXTENSION_SERVER_NAME: u16 = 0;
const NAME_TYPE_HOST: u8 = 0;
// A DNS name is at most 255 bytes, so a longer host name isn't one.
const MAX_HOST_LEN: usize = 255;

/// The first message of a TLS handshake, sent by the client in the clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// The server name the client asked for (SNI), with unusual bytes escaped as `\DDD`.
    pub sni: Option<String>,
}

impl ClientHello {
    /// Reads a ClientHello from the start of one TCP payload.
    ///
    /// Returns it once the server name is found or the whole message is present.
    /// `None` if the payload isn't a ClientHello, or is one that continues in
    /// later segments before reaching the server name; [`Dissector`](super::Dissector)
    /// joins those.
    pub fn parse(payload: &[u8]) -> Option<ClientHello> {
        match scan(payload) {
            Scan::Done(hello) => Some(hello),
            Scan::More | Scan::Not => None,
        }
    }
}

/// What the bytes of a stream so far say about a ClientHello at its start.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scan {
    /// The server name was found, or the whole message has no server name.
    Done(ClientHello),
    /// A ClientHello so far; the answer is in bytes not yet seen.
    More,
    /// Not a ClientHello, or a malformed one.
    Not,
}

enum Stop {
    More,
    Not,
}

/// Reads a ClientHello from `stream`, which may be only a prefix of what the client sent.
pub(super) fn scan(stream: &[u8]) -> Scan {
    let handshake = match handshake(stream) {
        Ok(handshake) => handshake,
        Err(stop) => return stop.into(),
    };
    let Some(header) = handshake.get(..HANDSHAKE_HEADER_LEN) else {
        return Scan::More;
    };
    if header[0] != HANDSHAKE_CLIENT_HELLO {
        return Scan::Not;
    }
    let len = declared(header);
    if len > MAX_HELLO_LEN {
        return Scan::Not;
    }
    let body = &handshake[HANDSHAKE_HEADER_LEN..];
    let reader = Reader {
        bytes: &body[..body.len().min(len)],
    };
    match hello(&reader, len) {
        Ok(sni) => Scan::Done(ClientHello { sni }),
        Err(stop) => stop.into(),
    }
}

/// Joins the handshake bytes of the records at the start of `stream`, stopping
/// once they hold the whole message or the stream runs out.
fn handshake(stream: &[u8]) -> Result<Vec<u8>, Stop> {
    let mut joined = Vec::new();
    let mut pos = 0;
    loop {
        let Some(header) = stream.get(pos..pos + RECORD_HEADER_LEN) else {
            // A partial record header is checked as far as it goes.
            let rest = &stream[pos.min(stream.len())..];
            if rest
                .first()
                .is_some_and(|&content| content != CONTENT_HANDSHAKE)
                || rest.get(1).is_some_and(|&major| major != VERSION_MAJOR)
                || rest.get(2).is_some_and(|&minor| minor > MAX_VERSION_MINOR)
            {
                return Err(Stop::Not);
            }
            return Ok(joined);
        };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != CONTENT_HANDSHAKE
            || header[1] != VERSION_MAJOR
            || header[2] > MAX_VERSION_MINOR
            || len == 0
            || len > MAX_RECORD_LEN
        {
            return Err(Stop::Not);
        }
        let start = pos + RECORD_HEADER_LEN;
        let end = start + len;
        let Some(fragment) = stream.get(start..end) else {
            joined.extend_from_slice(&stream[start.min(stream.len())..]);
            return Ok(joined);
        };
        joined.extend_from_slice(fragment);
        if joined.len() > MAX_HELLO_LEN + HANDSHAKE_HEADER_LEN {
            return Err(Stop::Not);
        }
        if let Some(header) = joined.get(..HANDSHAKE_HEADER_LEN)
            && joined.len() >= HANDSHAKE_HEADER_LEN + declared(header)
        {
            return Ok(joined);
        }
        pos = end;
    }
}

/// The length a 4-byte handshake header declares for its message body.
fn declared(header: &[u8]) -> usize {
    usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3])
}

/// Walks the ClientHello body, `len` bytes long, of which `reader` holds a prefix.
fn hello(reader: &Reader, len: usize) -> Result<Option<String>, Stop> {
    let mut pos = 2 + RANDOM_LEN;
    reader.need(0, pos, len)?;

    let session_id = usize::from(reader.u8(pos, len)?);
    if session_id > MAX_SESSION_ID_LEN {
        return Err(Stop::Not);
    }
    pos += 1 + session_id;

    let suites = usize::from(reader.u16(pos, len)?);
    if suites == 0 || suites % 2 != 0 {
        return Err(Stop::Not);
    }
    pos += 2 + suites;

    let compression = usize::from(reader.u8(pos, len)?);
    if compression == 0 {
        return Err(Stop::Not);
    }
    pos += 1 + compression;
    // A hello may end here, with no extensions at all.
    if pos == len {
        return Ok(None);
    }

    let extensions = usize::from(reader.u16(pos, len)?);
    pos += 2;
    // Extensions are the last field and must fill the rest of the message.
    if pos + extensions != len {
        return Err(Stop::Not);
    }
    while pos < len {
        let kind = reader.u16(pos, len)?;
        let size = usize::from(reader.u16(pos + 2, len)?);
        let start = pos + 4;
        let end = start + size;
        if end > len {
            return Err(Stop::Not);
        }
        if kind == EXTENSION_SERVER_NAME
            && let Some(name) = server_name(reader, start, end)?
        {
            return Ok(Some(name));
        }
        pos = end;
    }
    Ok(None)
}

/// Reads the `server_name` extension between `start` and `end`.
fn server_name(reader: &Reader, start: usize, end: usize) -> Result<Option<String>, Stop> {
    let list = usize::from(reader.u16(start, end)?);
    let mut pos = start + 2;
    if pos + list != end {
        return Err(Stop::Not);
    }
    while pos < end {
        let kind = reader.u8(pos, end)?;
        let size = usize::from(reader.u16(pos + 1, end)?);
        let name_start = pos + 3;
        let name = reader.bytes(name_start, size, end)?;
        if kind == NAME_TYPE_HOST {
            if size == 0 || size > MAX_HOST_LEN {
                return Err(Stop::Not);
            }
            let mut text = String::with_capacity(size);
            for &byte in name {
                escape_byte(&mut text, byte);
            }
            return Ok(Some(text));
        }
        pos = name_start + size;
    }
    Ok(None)
}

/// The bytes of a message seen so far.
///
/// Every read names the end of the structure it's in: reading past that end
/// means the message is malformed, while reading past the bytes seen so far
/// means more are needed.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl Reader<'_> {
    fn need(&self, pos: usize, n: usize, end: usize) -> Result<(), Stop> {
        if pos + n > end {
            Err(Stop::Not)
        } else if pos + n > self.bytes.len() {
            Err(Stop::More)
        } else {
            Ok(())
        }
    }

    fn bytes(&self, pos: usize, n: usize, end: usize) -> Result<&[u8], Stop> {
        self.need(pos, n, end)?;
        Ok(&self.bytes[pos..pos + n])
    }

    fn u8(&self, pos: usize, end: usize) -> Result<u8, Stop> {
        Ok(self.bytes(pos, 1, end)?[0])
    }

    fn u16(&self, pos: usize, end: usize) -> Result<u16, Stop> {
        let pair = self.bytes(pos, 2, end)?;
        Ok(u16::from_be_bytes([pair[0], pair[1]]))
    }
}

impl From<Stop> for Scan {
    fn from(stop: Stop) -> Scan {
        match stop {
            Stop::More => Scan::More,
            Stop::Not => Scan::Not,
        }
    }
}
