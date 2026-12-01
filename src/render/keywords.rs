use crate::error::YeyoError;
use aho_corasick::AhoCorasick;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

/// Keywords every capture starts with: common names of credential fields.
pub const BUILTIN_KEYWORDS: [&str; 7] = [
    "pass", "pwd", "token", "secret", "apikey", "api_key", "auth",
];
/// Most keywords yeyo holds, built-in ones included.
pub const MAX_KEYWORDS: usize = 100_000;
/// Longest keyword, in bytes.
pub const MAX_KEYWORD_LEN: usize = 64;
/// Largest keywords file `--keywords-file` reads, in bytes.
pub const MAX_KEYWORDS_FILE_BYTES: u64 = 10 * 1024 * 1024;

const COMMENT: char = '#';

/// Words highlighted wherever they appear in payload text.
///
/// Starts with [`BUILTIN_KEYWORDS`]; [`add_list`](Self::add_list) and
/// [`add_file`](Self::add_file) add more. Words are lowercased and kept once
/// each. Matching ignores ASCII case and finds a keyword inside longer words
/// too. When a keyword is part of a form or query key, that key's value is
/// also marked as a secret.
#[derive(Debug, Clone)]
pub struct Keywords {
    words: Vec<String>,
    matcher: AhoCorasick,
}

impl Keywords {
    /// The keywords in the order added, built-in ones first.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.words.iter().map(String::as_str)
    }

    /// How many keywords there are.
    pub fn len(&self) -> usize {
        self.words.len()
    }

    /// Whether there are no keywords. Always false, since the built-in ones
    /// are always present.
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Adds the keywords in a comma-separated list such as `"pam, boom"`.
    /// Spaces around each keyword are ignored.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Keywords`] if a keyword is empty or invalid (see
    /// [`add_file`](Self::add_file)), or the total would pass
    /// [`MAX_KEYWORDS`]. Nothing is added then.
    pub fn add_list(&mut self, list: &str) -> Result<(), YeyoError> {
        let mut words = Vec::new();
        for (index, word) in list.split(',').map(str::trim).enumerate() {
            let place = format!("keyword {}", index + 1);
            if word.is_empty() {
                return Err(invalid(format!("{place} is empty")));
            }
            words.push(checked(word, &place)?);
        }
        self.extend(words)
    }

    /// Adds the keywords in a file: one per line, with blank lines and lines
    /// starting with `#` skipped and spaces at both ends trimmed.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Keywords`] if the file can't be read, is larger than
    /// [`MAX_KEYWORDS_FILE_BYTES`] or isn't UTF-8; if a keyword is longer than
    /// [`MAX_KEYWORD_LEN`] or has characters other than printable ASCII
    /// without `=` and `&`; or if the total would pass [`MAX_KEYWORDS`].
    /// Nothing is added then.
    pub fn add_file(&mut self, path: &Path) -> Result<(), YeyoError> {
        let name = path.display();
        let file = File::open(path).map_err(|e| invalid(format!("cannot read {name}: {e}")))?;
        let mut text = String::new();
        // Read one byte past the limit to tell a full-size file from a larger one.
        file.take(MAX_KEYWORDS_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| invalid(format!("cannot read {name}: {e}")))?;
        if text.len() as u64 > MAX_KEYWORDS_FILE_BYTES {
            return Err(invalid(format!(
                "{name} is larger than {} MiB",
                MAX_KEYWORDS_FILE_BYTES / 1024 / 1024
            )));
        }
        let mut words = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let word = line.trim();
            if word.is_empty() || word.starts_with(COMMENT) {
                continue;
            }
            words.push(checked(word, &format!("{name} line {}", index + 1))?);
        }
        self.extend(words)
    }

    /// Whether `text` contains a keyword, ignoring ASCII case.
    pub(super) fn found_in(&self, text: &str) -> bool {
        self.matcher.is_match(text)
    }

    /// Byte ranges of every keyword occurrence in `text`, sorted and merged
    /// where they overlap or touch.
    pub(super) fn occurrences(&self, text: &str) -> Vec<(usize, usize)> {
        let mut hits: Vec<(usize, usize)> = self
            .matcher
            .find_overlapping_iter(text)
            .map(|hit| (hit.start(), hit.end()))
            .collect();
        hits.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in hits {
            match merged.last_mut() {
                Some((_, last_end)) if start <= *last_end => *last_end = (*last_end).max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    fn extend(&mut self, new: Vec<String>) -> Result<(), YeyoError> {
        let mut words = self.words.clone();
        let mut seen: HashSet<String> = words.iter().cloned().collect();
        for word in new {
            if seen.insert(word.clone()) {
                if words.len() == MAX_KEYWORDS {
                    return Err(invalid(format!("more than {MAX_KEYWORDS} keywords")));
                }
                words.push(word);
            }
        }
        *self = Self::build(words)?;
        Ok(())
    }

    fn build(words: Vec<String>) -> Result<Self, YeyoError> {
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&words)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(Self { words, matcher })
    }
}

impl Default for Keywords {
    /// The built-in keywords only.
    fn default() -> Self {
        let words: Vec<String> = BUILTIN_KEYWORDS
            .iter()
            .map(|word| word.to_string())
            .collect();
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&words)
            .expect("seven short built-in keywords always fit the matcher");
        Self { words, matcher }
    }
}

impl PartialEq for Keywords {
    fn eq(&self, other: &Self) -> bool {
        self.words == other.words
    }
}

impl Eq for Keywords {}

impl FromStr for Keywords {
    type Err = YeyoError;

    /// The built-in keywords plus a comma-separated list, as
    /// [`add_list`](Keywords::add_list) reads it.
    ///
    /// # Errors
    ///
    /// As [`add_list`](Keywords::add_list).
    fn from_str(list: &str) -> Result<Self, Self::Err> {
        let mut keywords = Self::default();
        keywords.add_list(list)?;
        Ok(keywords)
    }
}

// The keyword lowercased, if it is short enough and made of allowed bytes.
fn checked(word: &str, place: &str) -> Result<String, YeyoError> {
    if word.len() > MAX_KEYWORD_LEN {
        return Err(invalid(format!(
            "{place} is longer than {MAX_KEYWORD_LEN} bytes"
        )));
    }
    // '=' and '&' separate form keys from values, so a key can never contain them.
    if !word
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'=' && byte != b'&')
    {
        return Err(invalid(format!(
            "{place} may only use printable ASCII without spaces, '=' or '&'"
        )));
    }
    Ok(word.to_ascii_lowercase())
}

fn invalid(reason: String) -> YeyoError {
    YeyoError::Keywords(reason)
}
