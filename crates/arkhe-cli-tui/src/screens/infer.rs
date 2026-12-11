use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::{render_cost_preview, HashChip};
use crate::data::{CostEstimate, InferenceResult};
use crate::theme::Palette;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferPhase {
    Editing,
    Previewing,
    Executing,
    Done,
    Failed,
}

impl InferPhase {
    pub fn can_execute(self) -> bool {
        matches!(self, InferPhase::Previewing)
    }
}

#[derive(Debug, Clone)]
pub struct InferState {
    pub prompt: String,
    pub capability: String,
    pub phase: InferPhase,
    pub estimate: Option<CostEstimate>,
    pub result: Option<InferenceResult>,
    pub error: Option<String>,
}

impl Default for InferState {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            capability: "text_generation".into(),
            phase: InferPhase::Editing,
            estimate: None,
            result: None,
            error: None,
        }
    }
}

impl InferState {
    pub fn type_char(&mut self, c: char) {
        if self.phase == InferPhase::Editing {
            self.prompt.push(c);
        }
    }

    pub fn backspace(&mut self) {
        if self.phase == InferPhase::Editing {
            self.prompt.pop();
        }
    }

    pub fn request_preview(&mut self, estimate: CostEstimate) {
        if self.phase == InferPhase::Editing {
            self.estimate = Some(estimate);
            self.phase = InferPhase::Previewing;
        }
    }

    pub fn confirm(&mut self) -> bool {
        if self.phase.can_execute() {
            self.phase = InferPhase::Executing;
            true
        } else {
            false
        }
    }

    pub fn complete(&mut self, result: InferenceResult) {
        self.result = Some(result);
        self.phase = InferPhase::Done;
    }

    pub fn fail(&mut self, reason: String) {
        self.error = Some(reason);
        self.phase = InferPhase::Failed;
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &InferState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(area);

    render_prompt(frame, chunks[0], state);
    render_phase_indicator(frame, chunks[1], state);
    render_output(frame, chunks[2], state);
    render_actions(frame, chunks[3], state);
}

fn render_prompt(frame: &mut Frame<'_>, area: Rect, state: &InferState) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.infer.title.prompt"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let text = if state.prompt.is_empty() {
        arkhe_l10n::t("tui.infer.placeholder.prompt").into()
    } else {
        state.prompt.clone()
    };
    frame.render_widget(Paragraph::new(text).style(Palette::base()), inner);
}

fn render_phase_indicator(frame: &mut Frame<'_>, area: Rect, state: &InferState) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.infer.title.phase"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let phase_text = match state.phase {
        InferPhase::Editing => (
            "\u{25CF}",
            arkhe_l10n::t("tui.infer.phase.editing"),
            Palette::MUTED,
        ),
        InferPhase::Previewing => (
            "\u{25D0}",
            arkhe_l10n::t("tui.infer.phase.previewing"),
            Palette::PENDING,
        ),
        InferPhase::Executing => (
            "\u{25D0}",
            arkhe_l10n::t("tui.infer.phase.executing"),
            Palette::PENDING,
        ),
        InferPhase::Done => (
            "\u{2713}",
            arkhe_l10n::t("tui.infer.phase.done"),
            Palette::VERIFIED,
        ),
        InferPhase::Failed => (
            "\u{2717}",
            arkhe_l10n::t("tui.infer.phase.failed"),
            Palette::FAILED,
        ),
    };

    let mut spans = vec![
        ratatui::text::Span::styled(arkhe_l10n::t("tui.infer.label.capability"), Palette::dim()),
        ratatui::text::Span::raw(state.capability.clone()),
        ratatui::text::Span::raw("   "),
        ratatui::text::Span::styled(
            phase_text.0.to_string(),
            ratatui::style::Style::default().fg(phase_text.2),
        ),
        ratatui::text::Span::raw(" "),
        ratatui::text::Span::styled(
            phase_text.1.to_string(),
            ratatui::style::Style::default().fg(phase_text.2),
        ),
    ];

    if let Some(est) = &state.estimate {
        let preview = render_cost_preview(est);
        spans.push(ratatui::text::Span::raw("   "));
        spans.extend(preview.line.spans);
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), inner);
}

fn render_output(frame: &mut Frame<'_>, area: Rect, state: &InferState) {
    let block = Block::default()
        .title(arkhe_l10n::t("tui.infer.title.output"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = if let Some(result) = &state.result {
        vec![
            Line::from(result.output.clone()),
            Line::from(""),
            Line::from(vec![
                ratatui::text::Span::styled(
                    arkhe_l10n::t("tui.infer.label.model"),
                    Palette::dim(),
                ),
                ratatui::text::Span::raw(result.model_id.clone()),
            ]),
            Line::from(vec![
                ratatui::text::Span::styled(
                    arkhe_l10n::t("tui.infer.label.record_hash"),
                    Palette::dim(),
                ),
                ratatui::text::Span::styled(
                    HashChip::full(hex::encode(result.record_hash)).render(),
                    Palette::accent(),
                ),
            ]),
            Line::from(vec![
                ratatui::text::Span::styled(
                    arkhe_l10n::t("tui.infer.label.cost"),
                    Palette::dim(),
                ),
                ratatui::text::Span::raw(format!("{:.6}", result.cost)),
            ]),
        ]
    } else if let Some(err) = &state.error {
        vec![Line::from(ratatui::text::Span::styled(
            err.clone(),
            ratatui::style::Style::default().fg(Palette::FAILED),
        ))]
    } else {
        vec![Line::from(ratatui::text::Span::styled(
            arkhe_l10n::t("tui.infer.empty_result"),
            Palette::dim(),
        ))]
    };

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_actions(frame: &mut Frame<'_>, area: Rect, state: &InferState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let text = match state.phase {
        InferPhase::Editing => arkhe_l10n::t("tui.infer.actions.editing"),
        InferPhase::Previewing => arkhe_l10n::t("tui.infer.actions.previewing"),
        InferPhase::Executing => arkhe_l10n::t("tui.infer.actions.executing"),
        InferPhase::Done => arkhe_l10n::t("tui.infer.actions.done"),
        InferPhase::Failed => arkhe_l10n::t("tui.infer.actions.failed"),
    };

    frame.render_widget(Paragraph::new(text).style(Palette::muted()), inner);
}
