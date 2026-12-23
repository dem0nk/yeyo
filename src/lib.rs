//! yeyo: a packet sniffer with a live terminal view and Wireshark-style display filters.
//!
//! This crate is the library behind the `yeyo` binary. Packets flow through
//! five stages, one module each:
//!
//! ```text
//! capture → packet → dissect → filter → render
//! ```
//!
//! - [`capture`]: libpcap handles for live interfaces and savefiles, run on a
//!   worker thread.
//! - [`packet`]: raw bytes into typed link, network and transport headers.
//! - [`dissect`]: application payloads (HTTP/1.x, urlencoded forms, DNS,
//!   TLS server names), with TCP streams put back in order.
//! - [`filter`]: the `-Y` display-filter language.
//! - [`render`]: the live view and the plain line output.
//! - [`error`]: [`YeyoError`](error::YeyoError), shared by every stage.
//!
//! Every parser checks lengths before reading and returns an error for bad
//! input instead of panicking.

#![warn(missing_docs)]

pub mod capture;
pub mod dissect;
pub mod error;
pub mod filter;
pub mod packet;
pub mod render;
