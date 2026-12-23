use super::text::printable;
use super::theme;
use crate::error::YeyoError;
use crate::filter::{Filter, MAX_LEN};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::{Line, Span};
use unicode_width::UnicodeWidthChar;

const LABEL: &str = "display ";
const HINT: &str = "enter applies · esc cancels · empty shows every packet";

/// What a key did to the prompt.
pub(super) enum Outcome {
    Editing,
    Cancelled,
    /// Enter on a valid filter; `None` when it was empty.
    Applied(Option<Filter>),
}

/// The line where a display filter is typed.
#[derive(Debug, Default)]
pub(super) struct Prompt {
    text: Vec<char>,
    cursor: usize,
    error: Option<String>,
}

impl Prompt {
    pub(super) fn open(filter: Option<&Filter>) -> Self {
        let text: Vec<char> = filter
            .map_or("", Filter::text)
            .chars()
            // A filter from the command line can hold line breaks; one row can't.
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        Prompt {
            cursor: text.len(),
            text,
            error: None,
        }
    }

    pub(super) fn key(&mut self, key: KeyEvent) -> Outcome {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && !key.modifiers.contains(KeyModifiers::ALT)
        {
            if key.code == KeyCode::Char('u') {
                self.text.clear();
                self.cursor = 0;
                self.error = None;
            }
            return Outcome::Editing;
        }
        match key.code {
            KeyCode::Esc => return Outcome::Cancelled,
            KeyCode::Enter => return self.apply(),
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.text.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.text.remove(self.cursor);
                self.error = None;
            }
            KeyCode::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
                self.error = None;
            }
            KeyCode::Char(c) if !c.is_control() && self.text.len() < MAX_LEN => {
                self.text.insert(self.cursor, c);
                self.cursor += 1;
                self.error = None;
            }
            _ => {}
        }
        Outcome::Editing
    }

    fn apply(&mut self) -> Outcome {
        let text: String = self.text.iter().collect();
        if text.trim().is_empty() {
            return Outcome::Applied(None);
        }
        match Filter::parse(&text) {
            Ok(filter) => Outcome::Applied(Some(filter)),
            Err(YeyoError::DisplayFilter { column, reason, .. }) => {
                self.cursor = (column - 1).min(self.text.len());
                self.error = Some(format!("column {column}: {reason}"));
                Outcome::Editing
            }
            Err(e) => {
                self.error = Some(e.to_string());
                Outcome::Editing
            }
        }
    }

    /// The prompt's two rows, and the cursor's column in the first.
    pub(super) fn lines(&self, width: usize) -> (Vec<Line<'static>>, usize) {
        let cells: Vec<(String, usize)> = self
            .text
            .iter()
            .map(|c| {
                let shown = printable(c.encode_utf8(&mut [0; 4]).as_bytes());
                let width = shown.chars().filter_map(UnicodeWidthChar::width).sum();
                (shown, width)
            })
            .collect();
        // Leave a column for the cursor after the last character.
        let room = width.saturating_sub(LABEL.len() + 1);
        let mut start = self.cursor;
        let mut before = 0;
        while start > 0 && before + cells[start - 1].1 <= room {
            start -= 1;
            before += cells[start].1;
        }
        let shown: String = cells[start..]
            .iter()
            .map(|(text, _)| text.as_str())
            .collect();
        let first = Line::from(vec![
            Span::styled(LABEL, theme::FOLLOW),
            Span::styled(shown, theme::FILTER),
        ]);
        let second = match &self.error {
            // The reason can quote what was typed.
            Some(error) => Line::styled(printable(error.as_bytes()).replace('\n', " "), theme::BAD),
            None => Line::styled(HINT, theme::MUTED),
        };
        (vec![first, second], LABEL.len() + before)
    }
}
