use std::collections::VecDeque;

// Keeps memory and redraw time bounded on long captures.
const STREAM_LIMIT: usize = 64 * 1024;

/// Which end of a conversation sent some text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The side that opened the conversation.
    Client,
    /// The other side.
    Server,
}

#[derive(Debug)]
struct Chunk {
    side: Option<Side>,
    text: String,
}

/// Payload text in the order it was added, tagged by side, keeping the last 64 KiB.
#[derive(Debug, Default)]
pub struct Stream {
    chunks: VecDeque<Chunk>,
    len: usize,
}

impl Stream {
    /// Appends text from one side, dropping the oldest text past the cap; empty text is ignored.
    pub fn push(&mut self, side: Option<Side>, text: String) {
        if text.is_empty() {
            return;
        }
        self.len += text.len();
        self.chunks.push_back(Chunk { side, text });
        self.trim();
    }

    /// Removes all text.
    pub fn clear(&mut self) {
        self.chunks.clear();
        self.len = 0;
    }

    /// Bytes of text held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no text is held.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// All text, joined.
    pub fn text(&self) -> String {
        self.chunks
            .iter()
            .map(|chunk| chunk.text.as_str())
            .collect()
    }

    /// Each chunk with its side, oldest first.
    pub fn parts(&self) -> Vec<(Option<Side>, &str)> {
        self.chunks
            .iter()
            .map(|chunk| (chunk.side, chunk.text.as_str()))
            .collect()
    }

    fn trim(&mut self) {
        while self.len > STREAM_LIMIT {
            let excess = self.len - STREAM_LIMIT;
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            if front.text.len() <= excess {
                self.len -= front.text.len();
                self.chunks.pop_front();
            } else {
                let mut cut = excess;
                // Never cut inside a multi-byte character.
                while !front.text.is_char_boundary(cut) {
                    cut += 1;
                }
                front.text.drain(..cut);
                self.len -= cut;
            }
        }
    }
}
