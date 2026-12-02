//! Application-layer parsing of packet payloads.
//!
//! Recognizes HTTP/1.x requests and responses ([`Http`]) and decodes urlencoded
//! form bodies ([`form`], [`urldecode`]). Works on one payload at a time; there is
//! no TCP reassembly.

mod form;
mod http;

pub use form::{form, urldecode};
pub use http::{Header, Http, METHODS};

/// An application-layer message recognized in a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum App<'a> {
    /// An HTTP/1.x request or response.
    Http(Http<'a>),
}

/// Recognizes the application protocol of a payload, if yeyo knows it.
///
/// Only HTTP/1.x so far; anything else, including encrypted HTTPS, is `None`.
pub fn dissect(payload: &[u8]) -> Option<App<'_>> {
    Http::parse(payload).map(App::Http)
}
