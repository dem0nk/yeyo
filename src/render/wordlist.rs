use super::keywords::Keywords;
use super::theme::{self, panel};
use ratatui::Frame;
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use std::cell::Cell;

const WIDTH_PERCENT: u16 = 50;
const HEIGHT_PERCENT: u16 = 80;
const MIN_WIDTH: u16 = 30;
const MARKER: &str = "▶ ";
const NO_MARKER: &str = "  ";

/// The scrollable list of every keyword, opened with `w`.
#[derive(Debug, Default)]
pub(super) struct WordList {
    selected: usize,
    // Set while drawing, which only borrows the list, and read by the keys.
    top: Cell<usize>,
    page: Cell<usize>,
}

impl WordList {
    pub(super) fn up(&mut self, rows: usize) {
        self.selected = self.selected.saturating_sub(rows);
    }

    pub(super) fn down(&mut self, rows: usize, count: usize) {
        self.selected = self
            .selected
            .saturating_add(rows)
            .min(count.saturating_sub(1));
    }

    pub(super) fn first(&mut self) {
        self.selected = 0;
    }

    pub(super) fn last(&mut self, count: usize) {
        self.selected = count.saturating_sub(1);
    }

    /// Rows shown at once, as of the last draw.
    pub(super) fn page(&self) -> usize {
        self.page.get().max(1)
    }

    pub(super) fn draw(&self, frame: &mut Frame, keywords: &Keywords) {
        let count = keywords.len();
        let area = popup_area(frame.area(), count);
        let rows = usize::from(area.height.saturating_sub(2)).max(1);
        // Scroll only as far as needed to keep the selection on screen.
        let mut top = self.top.get();
        if self.selected < top {
            top = self.selected;
        } else if self.selected >= top + rows {
            top = self.selected + 1 - rows;
        }
        top = top.min(count.saturating_sub(rows));
        self.top.set(top);
        self.page.set(rows);

        // Only the visible rows are built, so even 100,000 keywords draw quickly.
        let lines: Vec<Line> = keywords
            .iter()
            .enumerate()
            .skip(top)
            .take(rows)
            .map(|(index, word)| {
                if index == self.selected {
                    Line::styled(format!("{MARKER}{word}"), theme::SELECTED)
                } else {
                    Line::from(vec![
                        Span::raw(NO_MARKER),
                        Span::styled(word.to_string(), theme::FOUND),
                    ])
                }
            })
            .collect();
        let last = (top + lines.len()).min(count);
        let title = format!("keywords {}–{last} of {count}", top + 1);
        frame.render_widget(Clear, area);
        frame.render_widget(Paragraph::new(lines).block(panel(&title)), area);
    }
}

fn popup_area(screen: Rect, rows: usize) -> Rect {
    let width = percent(screen.width, WIDTH_PERCENT)
        .max(MIN_WIDTH)
        .min(screen.width);
    let height = u16::try_from(rows)
        .unwrap_or(u16::MAX)
        .saturating_add(2)
        .min(percent(screen.height, HEIGHT_PERCENT));
    let [area] = Layout::horizontal([Constraint::Length(width)])
        .flex(Flex::Center)
        .areas(screen);
    let [area] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas(area);
    area
}

fn percent(cells: u16, percent: u16) -> u16 {
    let part = u32::from(cells) * u32::from(percent) / 100;
    u16::try_from(part).unwrap_or(cells)
}
