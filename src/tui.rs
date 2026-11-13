use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    symbols,
    text::{Line, Span},
    widgets::{
        canvas::{Canvas, Map, MapResolution, Points},
        Block, Borders, Cell, Row, Table, TableState, Paragraph,
    },
    Frame,
};
use std::time::Instant;

#[derive(Clone)]
pub struct Hop {
    pub time: String,
    pub exit_ip: String,
    pub country_code: String,
    pub country_flag: String,
    pub country_name: String,
    pub relay_info: String,
    pub lat: f64,
    pub lon: f64,
}

pub struct AppState {
    pub history: Vec<Hop>,
    pub table_state: TableState,
    pub next_rotation: std::time::Instant,
    pub rotation_interval_secs: u64,
    pub is_paused: bool,
    pub status_msg: String,
}

impl AppState {
    pub fn new(interval_secs: u64) -> Self {
        Self {
            history: Vec::new(),
            table_state: TableState::default(),
            next_rotation: std::time::Instant::now() + std::time::Duration::from_secs(interval_secs),
            rotation_interval_secs: interval_secs,
            is_paused: false,
            status_msg: "Initializing...".to_string(),
        }
    }

    pub fn toggle_pause(&mut self) -> bool {
        self.is_paused = !self.is_paused;
        if !self.is_paused {
            self.next_rotation = std::time::Instant::now() + std::time::Duration::from_secs(self.rotation_interval_secs);
        }
        self.is_paused
    }

    pub fn increase_interval(&mut self, delta_secs: u64) {
        self.rotation_interval_secs = self.rotation_interval_secs.saturating_add(delta_secs).min(3600);
        self.next_rotation = std::time::Instant::now() + std::time::Duration::from_secs(self.rotation_interval_secs);
    }

    pub fn decrease_interval(&mut self, delta_secs: u64) {
        self.rotation_interval_secs = self.rotation_interval_secs.saturating_sub(delta_secs).max(30);
        self.next_rotation = std::time::Instant::now() + std::time::Duration::from_secs(self.rotation_interval_secs);
    }

    pub fn add_hop(&mut self, hop: Hop) {
        if self.history.len() >= 100 {
            self.history.remove(0);
        }
        self.history.push(hop);
        if let Some(i) = self.history.len().checked_sub(1) {
            self.table_state.select(Some(i));
        }
    }

    pub fn next(&mut self) {
        let i = match self.table_state.selected() {
            Some(i) => {
                if i >= self.history.len().saturating_sub(1) {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(i));
    }

    pub fn previous(&mut self) {
        let i = match self.table_state.selected() {
            Some(i) => {
                if i == 0 {
                    self.history.len().saturating_sub(1)
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(i));
    }
}

pub fn draw_ui(f: &mut Frame, app: &mut AppState) {
    let area = f.area();
    let has_map = area.height >= 24;

    let chunks = if !has_map {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3), // Header
                Constraint::Min(6),    // Table
                Constraint::Length(3), // Footer
            ])
            .split(area)
    } else if area.height < 30 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3), // Header
                Constraint::Length(8), // Compact Map
                Constraint::Min(8),    // Table
                Constraint::Length(3), // Footer
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),  // Header
                Constraint::Min(10),    // Map
                Constraint::Length(12), // Table
                Constraint::Length(3),  // Footer
            ])
            .split(area)
    };

    // ── Header ───────────────────────────────────────────────────────────────
    let rotation_mode_span = if app.is_paused {
        Span::styled(" | [Auto-Rotate: PAUSED]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(format!(" | [Auto-Rotate: {}s]", app.rotation_interval_secs), Style::default().fg(Color::Cyan))
    };

    let header = Paragraph::new(Line::from(vec![
        Span::styled(" Ghost Router ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(" | Transparent Tor Proxy | Status: "),
        Span::styled(&app.status_msg, Style::default().fg(Color::Green)),
        rotation_mode_span,
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(header, chunks[0]);

    let (table_chunk, footer_chunk) = if has_map {
        // ── Map ──────────────────────────────────────────────────────────────
        let current_hop = app.history.last();
        let (lat, lon) = current_hop.map(|h| (h.lat, h.lon)).unwrap_or((0.0, 0.0));

        let canvas = Canvas::default()
            .block(Block::default().title(" World Map ").borders(Borders::ALL))
            .marker(symbols::Marker::Braille)
            .paint(move |ctx| {
                ctx.draw(&Map {
                    resolution: MapResolution::High,
                    color: Color::Red,
                });

                if lat != 0.0 || lon != 0.0 {
                    ctx.draw(&Points {
                        coords: &[(lon, lat)],
                        color: Color::Yellow,
                    });
                    ctx.print(lon, lat, Span::styled(" 📍", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
                }
            })
            .x_bounds([-180.0, 180.0])
            .y_bounds([-90.0, 90.0]);
        f.render_widget(canvas, chunks[1]);
        (chunks[2], chunks[3])
    } else {
        (chunks[1], chunks[2])
    };

    // ── Table ────────────────────────────────────────────────────────────────
    let selected_style = Style::default().add_modifier(Modifier::REVERSED).fg(Color::Yellow);
    let normal_style = Style::default();

    let header_cells = ["Time", "Exit IP", "Country", "Exit Relay"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(Color::Cyan)));
    let header = Row::new(header_cells).style(normal_style).height(1).bottom_margin(1);

    let rows: Vec<Row> = app.history.iter().map(|item| {
        let country_display = if !item.country_name.is_empty() {
            if !item.country_flag.is_empty() {
                format!("{} {}", item.country_flag, item.country_name)
            } else {
                item.country_name.clone()
            }
        } else if !item.country_code.is_empty() {
            if !item.country_flag.is_empty() {
                format!("{} {}", item.country_flag, item.country_code)
            } else {
                item.country_code.clone()
            }
        } else {
            "🌐 Unknown".to_string()
        };

        let cells = vec![
            Cell::from(item.time.clone()),
            Cell::from(item.exit_ip.clone()),
            Cell::from(country_display),
            Cell::from(item.relay_info.clone()),
        ];
        Row::new(cells).height(1).bottom_margin(0)
    }).collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10), // Time
            Constraint::Length(16), // IP
            Constraint::Length(22), // Country
            Constraint::Min(20),    // Relay Info
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(" Route History "))
    .row_highlight_style(selected_style)
    .highlight_symbol(">> ");

    f.render_stateful_widget(table, table_chunk, &mut app.table_state);

    // ── Footer ───────────────────────────────────────────────────────────────
    let remaining_str = if app.is_paused {
        "PAUSED".to_string()
    } else {
        format!("{}s", app.next_rotation.saturating_duration_since(Instant::now()).as_secs())
    };
    let footer_text = format!(
        " [q] Quit | [r] Rotate | [p] Pause/Resume | [+/-] Interval ({}s) | Next: {} | Split: ghost_router bypass <cmd> ",
        app.rotation_interval_secs, remaining_str
    );
    let footer = Paragraph::new(footer_text)
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(Color::DarkGray));
    f.render_widget(footer, footer_chunk);
}
