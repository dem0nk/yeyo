use super::clock::Clock;
use super::history::{Entry, History};
use super::summary::summary;
use super::theme::{self, panel};
use crate::error::YeyoError;
use crate::packet::link::LinkType;
use crate::packet::{Packet, Transport};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use std::cell::Cell;
use std::collections::VecDeque;

// Narrower lists leave the number and time out, so the addresses fit.
const MIN_WIDTH_FOR_TIME: u16 = 96;

/// The list of shown packets: live at the newest, or stopped at a selected one.
#[derive(Debug, Default)]
pub(super) struct Packets {
    /// Ids of the packets shown, oldest first.
    ids: VecDeque<u64>,
    selected: Option<u64>,
    pub(super) focused: bool,
    // Set while drawing, which only borrows the list, and read by the keys.
    top: Cell<u64>,
    page: Cell<usize>,
}

impl Packets {
    pub(super) fn push(&mut self, id: u64) {
        self.ids.push_back(id);
    }

    /// Forgets packets older than `first`; the selection stays, to be reported as gone.
    pub(super) fn drop_before(&mut self, first: u64) {
        while self.ids.pop_front_if(|id| *id < first).is_some() {}
    }

    /// Replaces the list; the selection moves to the nearest packet still shown.
    pub(super) fn replace(&mut self, ids: VecDeque<u64>) {
        self.ids = ids;
        if let Some(selected) = self.selected {
            let index = self
                .index_of(selected)
                .min(self.ids.len().saturating_sub(1));
            self.selected = self.ids.get(index).copied();
        }
    }

    pub(super) fn selected(&self) -> Option<u64> {
        self.selected
    }

    /// The selected packet, or the newest while live.
    pub(super) fn current(&self) -> Option<u64> {
        self.selected.or_else(|| self.ids.back().copied())
    }

    /// Stops the list at the current packet.
    pub(super) fn hold(&mut self) -> Option<u64> {
        self.selected = self.current();
        self.selected
    }

    /// Returns to the newest packet.
    pub(super) fn go_live(&mut self) {
        self.selected = None;
    }

    pub(super) fn page(&self) -> usize {
        self.page.get().max(1)
    }

    pub(super) fn up(&mut self, rows: usize) {
        let index = match self.selected {
            // The first step up stops the list where it is.
            None => self.ids.len().saturating_sub(rows),
            Some(id) => self.index_of(id).saturating_sub(rows),
        };
        self.selected = self.ids.get(index).copied();
    }

    /// Moves down; past the newest packet the list is live again.
    pub(super) fn down(&mut self, rows: usize) {
        if let Some(id) = self.selected {
            let at = self.index_of(id);
            // A dropped packet's place is taken by the oldest one kept.
            let gone = self.ids.get(at) != Some(&id);
            let index = at.saturating_add(if gone { rows - 1 } else { rows });
            self.selected = self.ids.get(index).copied();
        }
    }

    /// Moves to the next packet, stopping at the newest.
    pub(super) fn next(&mut self) {
        let before = self.selected;
        self.down(1);
        self.selected = self.selected.or(before);
    }

    pub(super) fn first(&mut self) {
        self.selected = self.ids.front().copied();
    }

    // Position of a packet, or of the next one if it isn't in the list.
    fn index_of(&self, id: u64) -> usize {
        self.ids.partition_point(|&other| other < id)
    }

    pub(super) fn draw(
        &self,
        frame: &mut Frame,
        area: Rect,
        history: &History,
        link_type: LinkType,
        clock: &Clock,
    ) {
        let mut block = panel("packets");
        if self.focused {
            block = block.border_style(theme::FOCUS);
        }
        if let Some(id) = self.selected {
            let note = if history.get(id).is_some() {
                " selected · End = live "
            } else {
                " selected packet no longer kept · End = live "
            };
            block = block.title(Line::styled(note, theme::FOLLOW).right_aligned());
        }
        let inner = block.inner(area);
        let rows = usize::from(inner.height);
        self.page.set(rows);
        if self.ids.is_empty() {
            let waiting = Line::styled("waiting for packets...", theme::MUTED);
            frame.render_widget(Paragraph::new(waiting).block(block), area);
            return;
        }

        let last_top = self.ids.len().saturating_sub(rows);
        let top = match self.selected {
            None => last_top,
            Some(id) => {
                // Scroll only as far as needed to keep the selection on screen.
                let at = self.index_of(id);
                self.index_of(self.top.get())
                    .clamp((at + 1).saturating_sub(rows.max(1)), at)
                    .min(last_top)
            }
        };
        if let Some(&id) = self.ids.get(top) {
            self.top.set(id);
        }
        let lines: Vec<Line> = self
            .ids
            .iter()
            .skip(top)
            .take(rows)
            .filter_map(|&id| Some((id, history.get(id)?)))
            .map(|(id, entry)| {
                let mut line = row(entry, link_type);
                if inner.width >= MIN_WIDTH_FOR_TIME {
                    let time = clock.since_start(entry.frame.time);
                    let prefix = format!("{:>5} {time:>10}  ", entry.number);
                    line.spans.insert(0, Span::styled(prefix, theme::MUTED));
                }
                if Some(id) == self.selected {
                    for span in &mut line.spans {
                        span.style = theme::SELECTED;
                    }
                }
                line
            })
            .collect();
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }
}

fn row(entry: &Entry, link_type: LinkType) -> Line<'static> {
    let len = entry.frame.len;
    match super::parse(link_type, &entry.frame) {
        Ok(packet) => {
            let app = entry.message.app(&packet);
            Line::from(vec![
                Span::styled(summary(&packet, app.as_ref()), protocol_style(&packet)),
                Span::styled(format!(" len {len}"), theme::MUTED),
            ])
        }
        Err(e) => bad_row(&e, len),
    }
}

fn bad_row(err: &YeyoError, len: u32) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("bad packet: {err}"), theme::BAD),
        Span::styled(format!(", len {len}"), theme::MUTED),
    ])
}

fn protocol_style(packet: &Packet<'_>) -> ratatui::style::Style {
    match packet.transport {
        Some(Transport::Tcp(_)) => theme::TCP,
        Some(Transport::Udp(_)) => theme::UDP,
        _ if packet.arp().is_some() => theme::ARP,
        _ => theme::OTHER,
    }
}
