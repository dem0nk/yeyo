use super::head::Scan;

/// Request methods recognized at the start of an HTTP/1.x request.
pub const METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];
// Bounds the work a hostile payload can cause.
const MAX_HEADERS: usize = 64;
const VERSION_PREFIX: &str = "HTTP/1.";
const STATUS_DIGITS: usize = 3;
const TOKEN_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";

/// One `Name: value` header line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header<'a> {
    /// Header name as sent; compare it case-insensitively.
    pub name: &'a str,
    /// Value with surrounding spaces and tabs trimmed.
    pub value: &'a str,
}

/// The start of an HTTP/1.x message: its headers and the body bytes seen with them.
///
/// It borrows from the bytes it was read from, which may end inside the headers or
/// the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http<'a> {
    /// A request such as `GET /index.html HTTP/1.1`.
    Request {
        /// Request method, one of [`METHODS`].
        method: &'a str,
        /// Request target as sent, including any query string.
        path: &'a str,
        /// Protocol version, e.g. `HTTP/1.1`.
        version: &'a str,
        /// Headers in order, at most 64; malformed lines are skipped.
        headers: Vec<Header<'a>>,
        /// Bytes after the blank line, as far as they were given.
        body: &'a [u8],
    },
    /// A response such as `HTTP/1.1 200 OK`.
    Response {
        /// Protocol version, e.g. `HTTP/1.1`.
        version: &'a str,
        /// Three-digit status code.
        status: u16,
        /// Reason phrase; may be empty.
        reason: &'a str,
        /// Headers in order, at most 64; malformed lines are skipped.
        headers: Vec<Header<'a>>,
        /// Bytes after the blank line, as far as they were given.
        body: &'a [u8],
    },
}

enum Start<'a> {
    Request {
        method: &'a str,
        path: &'a str,
        version: &'a str,
    },
    Response {
        version: &'a str,
        status: u16,
        reason: &'a str,
    },
}

impl<'a> Http<'a> {
    /// Parses a payload that starts with an HTTP/1.x request or status line.
    ///
    /// Returns `None` if it doesn't, or if the start line or a header line isn't
    /// UTF-8. Lines may end in CRLF or a bare LF.
    ///
    /// # Examples
    ///
    /// ```
    /// use yeyo::dissect::Http;
    ///
    /// let http = Http::parse(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").expect("a request");
    /// assert_eq!(http.method(), Some("GET"));
    /// assert_eq!(http.host(), Some("example.com"));
    ///
    /// assert!(Http::parse(b"\x16\x03\x01 encrypted").is_none());
    /// ```
    pub fn parse(payload: &'a [u8]) -> Option<Http<'a>> {
        let (first, rest) = next_line(payload)?;
        let start = start_line(std::str::from_utf8(first).ok()?)?;

        let mut headers = Vec::new();
        let mut body: &[u8] = &[];
        let mut remaining = rest;
        while let Some((line, rest)) = next_line(remaining) {
            remaining = rest;
            if line.is_empty() {
                body = rest;
                break;
            }
            // Binary data in the header block means this isn't HTTP text.
            let line = std::str::from_utf8(line).ok()?;
            if headers.len() < MAX_HEADERS
                && let Some(header) = header(line)
            {
                headers.push(header);
            }
        }

        Some(match start {
            Start::Request {
                method,
                path,
                version,
            } => Http::Request {
                method,
                path,
                version,
                headers,
                body,
            },
            Start::Response {
                version,
                status,
                reason,
            } => Http::Response {
                version,
                status,
                reason,
                headers,
                body,
            },
        })
    }

    /// The request method; `None` for a response.
    pub fn method(&self) -> Option<&'a str> {
        match self {
            Http::Request { method, .. } => Some(method),
            Http::Response { .. } => None,
        }
    }

    /// The request target, including any query string; `None` for a response.
    pub fn path(&self) -> Option<&'a str> {
        match self {
            Http::Request { path, .. } => Some(path),
            Http::Response { .. } => None,
        }
    }

    /// The status code; `None` for a request.
    pub fn status(&self) -> Option<u16> {
        match self {
            Http::Request { .. } => None,
            Http::Response { status, .. } => Some(*status),
        }
    }

    /// All parsed headers, in order.
    pub fn headers(&self) -> &[Header<'a>] {
        match self {
            Http::Request { headers, .. } | Http::Response { headers, .. } => headers,
        }
    }

    /// The body bytes that came with the headers.
    pub fn body(&self) -> &'a [u8] {
        match self {
            Http::Request { body, .. } | Http::Response { body, .. } => body,
        }
    }

    /// The first header with this name, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers()
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }

    /// The `Host` header.
    pub fn host(&self) -> Option<&'a str> {
        self.header("Host")
    }

    /// The `Content-Type` header.
    pub fn content_type(&self) -> Option<&'a str> {
        self.header("Content-Type")
    }
}

/// Whether `stream` starts with an HTTP/1.x message, and has all its headers.
pub(super) fn scan(stream: &[u8]) -> Scan<()> {
    let Some((first, mut rest)) = next_line(stream) else {
        return if could_start(stream) {
            Scan::More
        } else {
            Scan::Not
        };
    };
    if std::str::from_utf8(first)
        .ok()
        .and_then(start_line)
        .is_none()
    {
        return Scan::Not;
    }
    while let Some((line, after)) = next_line(rest) {
        if line.is_empty() {
            return Scan::Done(());
        }
        if std::str::from_utf8(line).is_err() {
            return Scan::Not;
        }
        rest = after;
    }
    Scan::More
}

// Whether a first line that isn't complete yet begins like a request or a response.
fn could_start(line: &[u8]) -> bool {
    let begins = |word: &[u8]| {
        let shared = word.len().min(line.len());
        line[..shared] == word[..shared]
    };
    begins(VERSION_PREFIX.as_bytes())
        || METHODS.iter().any(|method| {
            begins(method.as_bytes()) && line.get(method.len()).is_none_or(|&byte| byte == b' ')
        })
}

// A line without a trailing newline was cut off by the segment boundary, so it is
// not returned. Bare LF is accepted, as most servers do.
fn next_line(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = bytes.iter().position(|&byte| byte == b'\n')?;
    let line = &bytes[..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Some((line, &bytes[end + 1..]))
}

fn start_line(line: &str) -> Option<Start<'_>> {
    if line.starts_with(VERSION_PREFIX) {
        let (version, rest) = line.split_once(' ')?;
        if !is_version(version) {
            return None;
        }
        let (code, reason) = rest.split_once(' ').unwrap_or((rest, ""));
        if code.len() != STATUS_DIGITS || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return Some(Start::Response {
            version,
            status: code.parse().ok()?,
            reason,
        });
    }

    let mut parts = line.split(' ');
    let (method, path, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !METHODS.contains(&method)
        || path.is_empty()
        || !is_version(version)
    {
        return None;
    }
    Some(Start::Request {
        method,
        path,
        version,
    })
}

fn is_version(version: &str) -> bool {
    version
        .strip_prefix(VERSION_PREFIX)
        .is_some_and(|minor| minor.len() == 1 && minor.bytes().all(|byte| byte.is_ascii_digit()))
}

fn header(line: &str) -> Option<Header<'_>> {
    let (name, value) = line.split_once(':')?;
    if name.is_empty() || !name.bytes().all(is_token) {
        return None;
    }
    Some(Header {
        name,
        value: value.trim_matches([' ', '\t']),
    })
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || TOKEN_SYMBOLS.contains(&byte)
}
