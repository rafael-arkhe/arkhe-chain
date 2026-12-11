use crate::data::DataSource;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Dashboard,
    Gates,
    WormGraph,
    Invariants,
    Infer,
}

impl Screen {
    pub const ALL: [Screen; 5] = [
        Screen::Dashboard,
        Screen::Gates,
        Screen::WormGraph,
        Screen::Invariants,
        Screen::Infer,
    ];

    pub fn title(self) -> &'static str {
        self.title_for(arkhe_l10n::Locale::active())
    }

    pub fn title_for(self, locale: arkhe_l10n::Locale) -> &'static str {
        match self {
            Screen::Dashboard => arkhe_l10n::t_for(locale, "tui.screen.dashboard"),
            Screen::Gates => arkhe_l10n::t_for(locale, "tui.screen.gates"),
            Screen::WormGraph => arkhe_l10n::t_for(locale, "tui.screen.wormgraph"),
            Screen::Invariants => arkhe_l10n::t_for(locale, "tui.screen.invariants"),
            Screen::Infer => arkhe_l10n::t_for(locale, "tui.screen.infer"),
        }
    }

    pub fn index(self) -> usize {
        match self {
            Screen::Dashboard => 0,
            Screen::Gates => 1,
            Screen::WormGraph => 2,
            Screen::Invariants => 3,
            Screen::Infer => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Navigation,
    Content,
    Detail,
}

#[derive(Debug)]
pub struct App {
    pub screen: Screen,
    pub focus: Focus,
    pub selected: usize,
    pub show_detail: bool,
    pub should_quit: bool,
    pub wormgraph_selected: usize,
    pub invariants_selected: usize,
    pub wormgraph_limit: usize,
}

impl Default for App {
    fn default() -> Self {
        Self {
            screen: Screen::Dashboard,
            focus: Focus::Navigation,
            selected: 0,
            show_detail: false,
            should_quit: false,
            wormgraph_selected: 0,
            invariants_selected: 0,
            wormgraph_limit: 50,
        }
    }
}

impl App {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_screen(&mut self) {
        let i = (self.screen.index() + 1) % Screen::ALL.len();
        self.screen = Screen::ALL[i];
        self.show_detail = false;
    }

    pub fn prev_screen(&mut self) {
        let i = if self.screen.index() == 0 {
            Screen::ALL.len() - 1
        } else {
            self.screen.index() - 1
        };
        self.screen = Screen::ALL[i];
        self.show_detail = false;
    }

    pub fn set_screen(&mut self, s: Screen) {
        self.screen = s;
        self.show_detail = false;
    }

    pub fn scroll_down(&mut self, data: &dyn DataSource) {
        match self.screen {
            Screen::WormGraph => {
                let len = data.worm_events(self.wormgraph_limit).len();
                if len > 0 && self.wormgraph_selected + 1 < len {
                    self.wormgraph_selected += 1;
                }
            }
            Screen::Invariants => {
                let len = data.invariants().len();
                if len > 0 && self.invariants_selected + 1 < len {
                    self.invariants_selected += 1;
                }
            }
            _ => {}
        }
    }

    pub fn scroll_up(&mut self) {
        match self.screen {
            Screen::WormGraph => {
                self.wormgraph_selected = self.wormgraph_selected.saturating_sub(1);
            }
            Screen::Invariants => {
                self.invariants_selected = self.invariants_selected.saturating_sub(1);
            }
            _ => {}
        }
    }

    pub fn toggle_detail(&mut self) {
        self.show_detail = !self.show_detail;
    }

    pub fn quit(&mut self) {
        self.should_quit = true;
    }
}
