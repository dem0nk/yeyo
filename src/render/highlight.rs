use super::keywords::Keywords;
use crate::dissect::{METHODS, urldecode};

const SECRET_HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];
const VERSION_PREFIX: &str = "HTTP/1.";
// "HTTP/1.1 200"
const STATUS_LINE_LEN: usize = 12;
const TOKEN_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";
/// How a piece of payload text is highlighted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Ordinary text.
    Plain,
    /// HTTP method, or the version and code of a status line.
    Method,
    /// HTTP header name.
    Header,
    /// Form or query-string key.
    Key,
    /// A likely credential: auth headers, cookies, password or token values.
    Secret,
    /// A keyword.
    Found,
}

struct Pieces {
    ranges: Vec<(Mark, usize, usize)>,
}

impl Pieces {
    fn push(&mut self, mark: Mark, start: usize, end: usize) {
        if start == end {
            return;
        }
        match self.ranges.last_mut() {
            Some((last, _, last_end)) if *last == mark && *last_end == start => *last_end = end,
            _ => self.ranges.push((mark, start, end)),
        }
    }
}

/// Splits text into highlighted pieces that join back into exactly `text`.
///
/// Recognizes HTTP start lines, header names (only between a start line and the
/// blank line), `key=value` form and query pairs, likely secrets, and every
/// occurrence of the `keywords`.
///
/// # Examples
///
/// ```
/// use yeyo::render::{Keywords, Mark, marks};
///
/// let pieces = marks("user=ann&password=hunter2", &Keywords::default());
/// assert!(pieces.contains(&(Mark::Key, "user")));
/// assert!(pieces.contains(&(Mark::Found, "pass")));
/// assert!(pieces.contains(&(Mark::Secret, "hunter2")));
///
/// let joined: String = pieces.iter().map(|(_, text)| *text).collect();
/// assert_eq!(joined, "user=ann&password=hunter2");
///
/// let keywords: Keywords = "pam".parse()?;
/// assert!(marks("GET /pam HTTP/1.1", &keywords).contains(&(Mark::Found, "pam")));
/// # Ok::<(), yeyo::error::YeyoError>(())
/// ```
pub fn marks<'a>(text: &'a str, keywords: &Keywords) -> Vec<(Mark, &'a str)> {
    let mut pieces = Pieces { ranges: Vec::new() };
    let mut in_headers = false;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        let end = start + body.len();
        if let Some(method) = request_method(body) {
            pieces.push(Mark::Method, start, start + method.len());
            request_rest(&mut pieces, text, start + method.len(), end, keywords);
            in_headers = true;
        } else if is_status_line(body) {
            pieces.push(Mark::Method, start, start + STATUS_LINE_LEN);
            pieces.push(Mark::Plain, start + STATUS_LINE_LEN, end);
            in_headers = true;
        // The blank line ends the headers; later "name: value" lines are body text.
        } else if in_headers && body.is_empty() {
            in_headers = false;
        } else if in_headers && let Some(colon) = header_colon(body) {
            header(&mut pieces, text, start, start + colon, end);
        } else if is_form_line(body) {
            pairs(&mut pieces, text, start, end, keywords);
        } else {
            pieces.push(Mark::Plain, start, end);
        }
        pieces.push(Mark::Plain, end, start + line.len());
        start += line.len();
    }
    found(pieces, &keywords.occurrences(text))
        .ranges
        .into_iter()
        .map(|(mark, start, end)| (mark, &text[start..end]))
        .collect()
}

// Re-marks the parts of `pieces` covered by `hits` as found, keeping the rest.
fn found(pieces: Pieces, hits: &[(usize, usize)]) -> Pieces {
    if hits.is_empty() {
        return pieces;
    }
    let mut out = Pieces { ranges: Vec::new() };
    let mut next = 0;
    for (mark, start, end) in pieces.ranges {
        let mut at = start;
        while at < end {
            while hits.get(next).is_some_and(|&(_, hit_end)| hit_end <= at) {
                next += 1;
            }
            match hits.get(next) {
                Some(&(hit_start, hit_end)) if hit_start < end => {
                    if hit_start > at {
                        out.push(mark, at, hit_start);
                        at = hit_start;
                    }
                    let stop = hit_end.min(end);
                    out.push(Mark::Found, at, stop);
                    at = stop;
                }
                _ => {
                    out.push(mark, at, end);
                    at = end;
                }
            }
        }
    }
    out
}

fn request_method(line: &str) -> Option<&str> {
    let (method, _) = line.split_once(' ')?;
    METHODS.contains(&method).then_some(method)
}

fn request_rest(pieces: &mut Pieces, text: &str, start: usize, end: usize, keywords: &Keywords) {
    let Some(question) = text[start..end].find('?').map(|at| start + at) else {
        pieces.push(Mark::Plain, start, end);
        return;
    };
    pieces.push(Mark::Plain, start, question + 1);
    let query_end = text[question + 1..end]
        .find(' ')
        .map_or(end, |at| question + 1 + at);
    pairs(pieces, text, question + 1, query_end, keywords);
    pieces.push(Mark::Plain, query_end, end);
}

fn is_status_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    line.starts_with(VERSION_PREFIX)
        && bytes.len() >= STATUS_LINE_LEN
        && bytes[7].is_ascii_digit()
        && bytes[8] == b' '
        && bytes[9..STATUS_LINE_LEN].iter().all(u8::is_ascii_digit)
        && bytes.get(STATUS_LINE_LEN).is_none_or(|&byte| byte == b' ')
}

fn header_colon(line: &str) -> Option<usize> {
    let colon = line.find(':')?;
    let name = &line.as_bytes()[..colon];
    let valid = !name.is_empty()
        && name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || TOKEN_SYMBOLS.contains(&byte));
    valid.then_some(colon)
}

fn header(pieces: &mut Pieces, text: &str, start: usize, colon: usize, end: usize) {
    pieces.push(Mark::Header, start, colon);
    let value = text[colon..end]
        .find(|c: char| c != ':' && c != ' ')
        .map_or(end, |at| colon + at);
    pieces.push(Mark::Plain, colon, value);
    let name = &text[start..colon];
    let secret = SECRET_HEADERS
        .iter()
        .any(|header| header.eq_ignore_ascii_case(name));
    let mark = if secret { Mark::Secret } else { Mark::Plain };
    pieces.push(mark, value, end);
}

// A urlencoded body has no raw whitespace, which keeps prose with '=' unmarked.
fn is_form_line(line: &str) -> bool {
    line.contains('=') && !line.contains(char::is_whitespace)
}

fn pairs(pieces: &mut Pieces, text: &str, start: usize, end: usize, keywords: &Keywords) {
    let mut pair_start = start;
    while pair_start <= end {
        let pair_end = text[pair_start..end]
            .find('&')
            .map_or(end, |at| pair_start + at);
        match text[pair_start..pair_end].find('=') {
            Some(at) => {
                let eq = pair_start + at;
                pieces.push(Mark::Key, pair_start, eq);
                pieces.push(Mark::Plain, eq, eq + 1);
                let mark = if is_secret_key(&text[pair_start..eq], keywords) {
                    Mark::Secret
                } else {
                    Mark::Plain
                };
                pieces.push(mark, eq + 1, pair_end);
            }
            None => pieces.push(Mark::Plain, pair_start, pair_end),
        }
        pieces.push(Mark::Plain, pair_end, (pair_end + 1).min(end));
        pair_start = pair_end + 1;
    }
}

// A key such as `pa%73s` only shows its keyword once decoded.
fn is_secret_key(key: &str, keywords: &Keywords) -> bool {
    keywords.found_in(key) || (key.contains('%') && keywords.found_in(&urldecode(key.as_bytes())))
}
