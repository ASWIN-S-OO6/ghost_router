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
    pub relay_info: String,
    pub lat: f64,
    pub lon: f64,
}

pub struct AppState {
    pub history: Vec<Hop>,
    pub table_state: TableState,
    pub next_rotation: std::time::Instant,
    pub rotation_interval_secs: u64,
    pub running: bool,
    pub status_msg: String,
}

impl AppState {
    pub fn new(interval_secs: u64) -> Self {
        Self {
            history: Vec::new(),
            table_state: TableState::default(),
            next_rotation: std::time::Instant::now() + std::time::Duration::from_secs(interval_secs),
            rotation_interval_secs: interval_secs,
            running: true,
            status_msg: "Initializing...".to_string(),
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
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Min(10),   // Map
            Constraint::Length(12), // Table
            Constraint::Length(3), // Footer
        ])
        .split(f.area());

    // ── Header ───────────────────────────────────────────────────────────────
    let header = Paragraph::new(Line::from(vec![
        Span::styled(" Ghost Router ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(" | System-Wide Transparent Proxy | Status: "),
        Span::styled(&app.status_msg, Style::default().fg(Color::Green)),
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(header, chunks[0]);

    // ── Map ──────────────────────────────────────────────────────────────────
    let current_hop = app.history.last();
    let (lat, lon) = current_hop.map(|h| (h.lat, h.lon)).unwrap_or((0.0, 0.0));

    let canvas = Canvas::default()
        .block(Block::default().title(" World Map ").borders(Borders::ALL))
        .marker(symbols::Marker::Braille)
        .paint(move |ctx| {
            ctx.draw(&Map {
                resolution: MapResolution::High,
                color: Color::White,
            });

            // Draw current location point
            if lat != 0.0 || lon != 0.0 {
                ctx.draw(&Points {
                    coords: &[(lon, lat)],
                    color: Color::Red,
                });
                ctx.print(lon, lat, Span::styled(" X", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)));
            }
        })
        .x_bounds([-180.0, 180.0])
        .y_bounds([-90.0, 90.0]);
    f.render_widget(canvas, chunks[1]);

    // ── Table ────────────────────────────────────────────────────────────────
    let selected_style = Style::default().add_modifier(Modifier::REVERSED).fg(Color::Yellow);
    let normal_style = Style::default();

    let header_cells = ["Time", "Exit IP", "Country", "Exit Relay"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(Color::Cyan)));
    let header = Row::new(header_cells).style(normal_style).height(1).bottom_margin(1);

    let rows: Vec<Row> = app.history.iter().map(|item| {
        let cells = vec![
            Cell::from(item.time.clone()),
            Cell::from(item.exit_ip.clone()),
            Cell::from(format!("{} {}", item.country_flag, item.country_code)),
            Cell::from(item.relay_info.clone()),
        ];
        Row::new(cells).height(1).bottom_margin(0)
    }).collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10), // Time
            Constraint::Length(16), // IP
            Constraint::Length(10), // Country
            Constraint::Min(20),    // Relay Info
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(" Route History "))
    .highlight_style(selected_style)
    .highlight_symbol(">> ");

    f.render_stateful_widget(table, chunks[2], &mut app.table_state);

    // ── Footer ───────────────────────────────────────────────────────────────
    let remaining = app.next_rotation.saturating_duration_since(Instant::now()).as_secs();
    let footer_text = format!(" [q] Quit | [r] Force Rotate IP | Next rotation in {}s ", remaining);
    let footer = Paragraph::new(footer_text)
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(Color::DarkGray));
    f.render_widget(footer, chunks[3]);
}
