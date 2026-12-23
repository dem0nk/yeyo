use unicode_width::UnicodeWidthChar;

const TAB: &str = "    ";
const HIDDEN: char = '.';

/// Turns untrusted bytes into text that is safe to print to a terminal.
///
/// Invalid UTF-8, control characters and bidirectional overrides become `.`,
/// tabs become four spaces and CRLF becomes LF.
pub fn printable(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => out.push('\n'),
            // CRLF becomes a plain line break; a lone CR could move the cursor and is hidden.
            '\r' if chars.peek() == Some(&'\n') => {}
            '\t' => out.push_str(TAB),
            c if is_hidden(c) => out.push(HIDDEN),
            c => out.push(c),
        }
    }
    out
}

/// Formats a byte count for people, e.g. `512 B` or `1.5 KiB`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    // 1023.95 would print as "1024.0"; move to the next unit instead.
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Splits text into rows at most `width` columns wide, also breaking at newlines.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    wrap_tagged(&[((), text)], width)
        .into_iter()
        .map(|row| row.into_iter().map(|(_, piece)| piece).collect())
        .collect()
}

/// Like [`wrap`], but keeps each piece's tag so styling survives row breaks.
pub fn wrap_tagged<T: Copy + PartialEq>(
    parts: &[(T, &str)],
    width: usize,
) -> Vec<Vec<(T, String)>> {
    let mut rows = Vec::new();
    if width == 0 {
        return rows;
    }
    let mut row: Vec<(T, String)> = Vec::new();
    let mut used = 0;
    for &(tag, text) in parts {
        for c in text.chars() {
            if c == '\n' {
                rows.push(std::mem::take(&mut row));
                used = 0;
                continue;
            }
            let w = c.width().unwrap_or(0);
            if used + w > width && !row.is_empty() {
                rows.push(std::mem::take(&mut row));
                used = 0;
            }
            match row.last_mut() {
                Some((last, piece)) if *last == tag => piece.push(c),
                _ => row.push((tag, c.to_string())),
            }
            used += w;
        }
    }
    rows.push(row);
    rows
}

// Control and bidi-override characters let payloads rewrite the terminal or disguise
// text (CVE-2021-42574), so they are shown as dots.
pub(super) fn is_hidden(c: char) -> bool {
    c.is_control()
        || c == char::REPLACEMENT_CHARACTER
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}
