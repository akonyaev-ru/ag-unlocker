use std::io;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap,
};
use ratatui::Frame;

use crate::backup::{backup_dir, data_dir};
use crate::net::{check_dns_all, run_verify, DnsEntry, VerifyReport};
use crate::patch::{
    inspect_all_targets, patch_binary, patch_js, revert_file, TargetKind, TargetState, TargetStatus,
};
use crate::targets::{
    detect_running_targets, find_bin_targets, find_js_targets, save_custom_path, shorten_home,
};

const STAR_SPINNER: &[&str] = &["✦", "✧", "⋆", "✵", "✧", "✦", "·", "⋆"];

// Космическая палитра Deep Space + Gemini Aurora / Starlight
const SPACE_BG: Color = Color::Rgb(9, 10, 16);
const PANEL_BG: Color = Color::Rgb(13, 15, 24);
const SELECT_BG: Color = Color::Rgb(24, 27, 46);
const PILL_BG: Color = Color::Rgb(22, 25, 42);
const BORDER_DIM: Color = Color::Rgb(54, 58, 84);
const STAR_TEXT: Color = Color::Rgb(236, 240, 255);
const STAR_MUTED: Color = Color::Rgb(130, 138, 168);
const STAR_FAINT: Color = Color::Rgb(84, 90, 118);
const STATUS_OK: Color = Color::Rgb(74, 222, 128);
const STATUS_WARN: Color = Color::Rgb(251, 191, 36);
const STATUS_ERR: Color = Color::Rgb(248, 113, 113);

const GEMINI_STOPS: [(u8, u8, u8); 5] = [
    (93, 169, 255),  // звёздный голубой
    (124, 108, 255), // индиго Gemini
    (184, 108, 255), // фиолетовая туманность
    (238, 108, 184), // розовая звезда
    (112, 206, 250), // голубой блеск
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Apply,
    ApplyNoNode,
    Revert,
    Verify,
    AddPathModal,
    Refresh,
    MoveUp,
    MoveDown,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogLevel {
    Ok,
    Warn,
    Err,
    Info,
}

#[derive(Clone, Debug)]
struct LogEntry {
    level: LogLevel,
    text: String,
}

enum WorkerDone {
    Refresh {
        targets: Vec<TargetStatus>,
        running: Vec<String>,
        dns: Vec<DnsEntry>,
    },
    Apply {
        targets: Vec<TargetStatus>,
        running: Vec<String>,
        logs: Vec<LogEntry>,
    },
    Revert {
        targets: Vec<TargetStatus>,
        running: Vec<String>,
        logs: Vec<LogEntry>,
    },
    Verify {
        report: VerifyReport,
    },
    AddPath {
        targets: Vec<TargetStatus>,
        running: Vec<String>,
        entry: LogEntry,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputMode {
    Normal,
    AddPath,
}

struct App {
    targets: Vec<TargetStatus>,
    list_state: ListState,
    running: Vec<String>,
    dns: Vec<DnsEntry>,
    verify: Option<VerifyReport>,
    logs: Vec<LogEntry>,
    busy: Option<String>,
    rx: Option<Receiver<WorkerDone>>,
    tick: usize,
    mode: InputMode,
    path_input: String,
    should_quit: bool,
    loaded_once: bool,
}

/// Плавный циклический градиент Gemini по фазе `t` (0.0..1.0).
pub fn gemini_color(t: f32) -> Color {
    let wrapped = t.rem_euclid(1.0);
    let n = GEMINI_STOPS.len();
    let scaled = wrapped * n as f32;
    let idx = (scaled.floor() as usize) % n;
    let next = (idx + 1) % n;
    let frac = scaled - scaled.floor();
    let (r1, g1, b1) = GEMINI_STOPS[idx];
    let (r2, g2, b2) = GEMINI_STOPS[next];
    let lerp = |a: u8, b: u8| -> u8 { (a as f32 + (b as f32 - a as f32) * frac).round() as u8 };
    Color::Rgb(lerp(r1, r2), lerp(g1, g2), lerp(b1, b2))
}

fn gradient_spans(text: &str, phase: f32, bg: Option<Color>, bold: bool) -> Vec<Span<'static>> {
    let chars: Vec<char> = text.chars().collect();
    let denom = chars.len().max(1) as f32;
    chars
        .into_iter()
        .enumerate()
        .map(|(i, ch)| {
            let col = gemini_color(phase + (i as f32) / (denom * 1.15));
            let mut style = Style::default().fg(col);
            if let Some(bg_col) = bg {
                style = style.bg(bg_col);
            }
            if bold {
                style = style.add_modifier(Modifier::BOLD);
            }
            Span::styled(ch.to_string(), style)
        })
        .collect()
}

/// Сортирует цели: существующие (сначала не пропатченные и ошибки, затем пропатченные) наверху, отсутствующие — внизу.
pub fn sort_targets(targets: &mut [TargetStatus]) {
    targets.sort_by_key(|t| match &t.state {
        TargetState::Unpatched(_) => 0u8,
        TargetState::Error(_) => 1u8,
        TargetState::Patched(_) => 2u8,
        TargetState::Missing => 3u8,
    });
}

/// Группирует хелперы `Antigravity Helper*`, чтобы шапка оставалась компактной.
pub fn format_running_summary(running: &[String]) -> String {
    let mut main_ag = false;
    let mut ag_helpers = 0usize;
    let mut others: Vec<String> = Vec::new();

    for name in running {
        let lower = name.to_lowercase();
        if lower == "antigravity" || lower == "antigravity.exe" {
            main_ag = true;
        } else if lower.starts_with("antigravity helper") {
            ag_helpers += 1;
        } else {
            others.push(name.clone());
        }
    }

    let mut parts = Vec::new();
    if main_ag {
        if ag_helpers > 0 {
            parts.push(format!("Antigravity (+{ag_helpers})"));
        } else {
            parts.push("Antigravity".into());
        }
    } else if ag_helpers > 0 {
        parts.push(format!("Antigravity Helper (×{ag_helpers})"));
    }
    parts.extend(others);
    parts.join(", ")
}

/// Компактно сокращает длинный путь с сохранением имени файла в конце.
pub fn compact_path(p: &Path, max_chars: usize) -> String {
    let short = shorten_home(p);
    let chars: Vec<char> = short.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return short;
    }
    let keep_tail = (max_chars * 2 / 3).max(12).min(chars.len() - 1);
    let keep_head = max_chars.saturating_sub(keep_tail + 1);
    let head: String = chars[..keep_head].iter().collect();
    let tail: String = chars[chars.len() - keep_tail..].iter().collect();
    format!("{head}…{tail}")
}

/// Компактное отображение списка IPv4 (например `172.217.113.4 (+7)`).
pub fn format_dns_ips(ips: &[std::net::Ipv4Addr]) -> String {
    match ips {
        [] => "НЕ РАЗРЕШАЕТСЯ".into(),
        [only] => only.to_string(),
        [first, rest @ ..] => format!("{first} (+{})", rest.len()),
    }
}

impl App {
    /// Мгновенный старт без синхронного чтения тяжёлых бинарников на главном потоке.
    fn new_initial() -> Self {
        Self {
            targets: Vec::new(),
            list_state: ListState::default(),
            running: Vec::new(),
            dns: Vec::new(),
            verify: None,
            logs: vec![LogEntry {
                level: LogLevel::Info,
                text: format!("Папка данных: {}", shorten_home(&data_dir())),
            }],
            busy: None,
            rx: None,
            tick: 0,
            mode: InputMode::Normal,
            path_input: String::new(),
            should_quit: false,
            loaded_once: false,
        }
    }

    fn push_log(&mut self, level: LogLevel, text: impl Into<String>) {
        self.logs.push(LogEntry { level, text: text.into() });
        if self.logs.len() > 80 {
            let drain = self.logs.len() - 80;
            self.logs.drain(0..drain);
        }
    }

    fn clamp_selection(&mut self) {
        if self.targets.is_empty() {
            self.list_state.select(None);
        } else {
            let idx = self.list_state.selected().unwrap_or(0).min(self.targets.len() - 1);
            self.list_state.select(Some(idx));
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.targets.is_empty() {
            self.list_state.select(None);
            return;
        }
        let len = self.targets.len() as isize;
        let cur = self.list_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len) as usize;
        self.list_state.select(Some(next));
    }

    fn start_worker<F>(&mut self, label: impl Into<String>, job: F)
    where
        F: FnOnce() -> WorkerDone + Send + 'static,
    {
        if self.busy.is_some() {
            self.push_log(LogLevel::Warn, "Дождитесь завершения текущей операции");
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.busy = Some(label.into());
        self.rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(job());
        });
    }

    fn trigger_refresh(&mut self) {
        self.start_worker("Сканирование целей и DNS…", || {
            let mut targets = inspect_all_targets(&[]);
            sort_targets(&mut targets);
            WorkerDone::Refresh {
                targets,
                running: detect_running_targets(),
                dns: check_dns_all(),
            }
        });
    }

    fn trigger_apply(&mut self, skip_node: bool) {
        let label = if skip_node {
            "Применение патча (без Node.js)…"
        } else {
            "Применение патча…"
        };
        self.start_worker(label, move || {
            let mut logs = Vec::new();
            for p in find_bin_targets(&[]) {
                let res = patch_binary(&p);
                let lvl = if res.ok { LogLevel::Ok } else { LogLevel::Err };
                logs.push(LogEntry {
                    level: lvl,
                    text: format!("BIN {}: {}", shorten_home(&p), res.message),
                });
            }
            for p in find_js_targets(&[]) {
                let res = patch_js(&p, skip_node);
                let lvl = if res.ok { LogLevel::Ok } else { LogLevel::Err };
                logs.push(LogEntry {
                    level: lvl,
                    text: format!("JS  {}: {}", shorten_home(&p), res.message),
                });
            }
            logs.push(LogEntry {
                level: LogLevel::Info,
                text: format!("Бэкапы: {}. Перезапустите Antigravity.", shorten_home(&backup_dir())),
            });
            let mut targets = inspect_all_targets(&[]);
            sort_targets(&mut targets);
            WorkerDone::Apply { targets, running: detect_running_targets(), logs }
        });
    }

    fn trigger_revert(&mut self) {
        self.start_worker("Откат патча из бэкапов…", || {
            let mut logs = Vec::new();
            for p in find_bin_targets(&[]) {
                let res = revert_file(&p, "Antigravity / agy");
                let lvl = if res.ok { LogLevel::Ok } else { LogLevel::Err };
                logs.push(LogEntry {
                    level: lvl,
                    text: format!("BIN {}: {}", shorten_home(&p), res.message),
                });
            }
            for p in find_js_targets(&[]) {
                let res = revert_file(&p, "Antigravity IDE");
                let lvl = if res.ok { LogLevel::Ok } else { LogLevel::Err };
                logs.push(LogEntry {
                    level: lvl,
                    text: format!("JS  {}: {}", shorten_home(&p), res.message),
                });
            }
            let mut targets = inspect_all_targets(&[]);
            sort_targets(&mut targets);
            WorkerDone::Revert { targets, running: detect_running_targets(), logs }
        });
    }

    fn trigger_verify(&mut self) {
        self.start_worker("Проверка DNS, TLS, IPv4/IPv6 и геолокации Google…", || {
            WorkerDone::Verify { report: run_verify() }
        });
    }

    fn trigger_add_path(&mut self, raw: String) {
        self.start_worker("Добавление пользовательского пути…", move || {
            let res = save_custom_path(&raw);
            let entry = LogEntry {
                level: if res.ok { LogLevel::Ok } else { LogLevel::Err },
                text: res.message,
            };
            let mut targets = inspect_all_targets(&[]);
            sort_targets(&mut targets);
            WorkerDone::AddPath { targets, running: detect_running_targets(), entry }
        });
    }

    fn poll_worker(&mut self) {
        let done = match self.rx.as_ref().map(Receiver::try_recv) {
            Some(Ok(msg)) => Some(msg),
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                self.busy = None;
                self.rx = None;
                self.push_log(LogLevel::Err, "Фоновая операция завершилась неожиданно");
                None
            }
            _ => None,
        };
        let Some(msg) = done else {
            return;
        };
        self.busy = None;
        self.rx = None;
        match msg {
            WorkerDone::Refresh { targets, running, dns } => {
                let first_load = !self.loaded_once;
                self.loaded_once = true;
                self.targets = targets;
                self.running = running;
                self.dns = dns;
                self.clamp_selection();
                if first_load && !self.running.is_empty() {
                    let summary = format_running_summary(&self.running);
                    self.push_log(
                        LogLevel::Warn,
                        format!("Запущены процессы ({summary}) — закройте до патча или перезапустите после"),
                    );
                }
                self.push_log(LogLevel::Info, "Статус целей и DNS обновлены");
            }
            WorkerDone::Apply { targets, running, logs } => {
                self.targets = targets;
                self.running = running;
                self.clamp_selection();
                for e in logs {
                    self.push_log(e.level, e.text);
                }
            }
            WorkerDone::Revert { targets, running, logs } => {
                self.targets = targets;
                self.running = running;
                self.clamp_selection();
                for e in logs {
                    self.push_log(e.level, e.text);
                }
            }
            WorkerDone::Verify { report } => {
                let msg = format!(
                    "Проверка сети: {} ({:.2} с)",
                    if report.ok { "ОК" } else { "есть проблемы" },
                    report.elapsed.as_secs_f64()
                );
                let lvl = if report.ok { LogLevel::Ok } else { LogLevel::Warn };
                self.verify = Some(report);
                self.push_log(lvl, msg);
            }
            WorkerDone::AddPath { targets, running, entry } => {
                self.targets = targets;
                self.running = running;
                self.clamp_selection();
                self.push_log(entry.level, entry.text);
            }
        }
    }

    fn handle_action(&mut self, action: Action) {
        match action {
            Action::Apply => self.trigger_apply(false),
            Action::ApplyNoNode => self.trigger_apply(true),
            Action::Revert => self.trigger_revert(),
            Action::Verify => self.trigger_verify(),
            Action::AddPathModal => {
                if self.busy.is_none() {
                    self.path_input.clear();
                    self.mode = InputMode::AddPath;
                }
            }
            Action::Refresh => self.trigger_refresh(),
            Action::MoveUp => self.move_selection(-1),
            Action::MoveDown => self.move_selection(1),
            Action::Quit => self.should_quit = true,
        }
    }

    fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        if modifiers.contains(KeyModifiers::CONTROL)
            && matches!(code, KeyCode::Char('c' | 'C' | 'с' | 'С'))
        {
            self.should_quit = true;
            return;
        }
        match self.mode {
            InputMode::AddPath => match code {
                KeyCode::Esc => {
                    self.mode = InputMode::Normal;
                    self.path_input.clear();
                }
                KeyCode::Enter => {
                    let raw = self.path_input.trim().to_string();
                    self.mode = InputMode::Normal;
                    self.path_input.clear();
                    if !raw.is_empty() {
                        self.trigger_add_path(raw);
                    }
                }
                KeyCode::Backspace => {
                    self.path_input.pop();
                }
                KeyCode::Char(c) => {
                    self.path_input.push(c);
                }
                _ => {}
            },
            InputMode::Normal => {
                if let Some(action) = map_key_to_action(code, modifiers) {
                    self.handle_action(action);
                }
            }
        }
    }

    fn target_counts(&self) -> (usize, usize) {
        let mut existing = 0;
        let mut patched = 0;
        for t in &self.targets {
            match t.state {
                TargetState::Patched(_) => {
                    existing += 1;
                    patched += 1;
                }
                TargetState::Unpatched(_) | TargetState::Error(_) => {
                    existing += 1;
                }
                TargetState::Missing => {}
            }
        }
        (patched, existing)
    }

    fn aurora_phase(&self) -> f32 {
        (self.tick as f32) * 0.025
    }
}

pub fn map_key_to_action(code: KeyCode, modifiers: KeyModifiers) -> Option<Action> {
    if modifiers.contains(KeyModifiers::CONTROL)
        && matches!(code, KeyCode::Char('c' | 'C' | 'с' | 'С'))
    {
        return Some(Action::Quit);
    }
    match code {
        KeyCode::Char('a' | 'A' | 'ф' | 'Ф' | '2') => Some(Action::Apply),
        KeyCode::Char('n' | 'N' | 'т' | 'Т' | '3') => Some(Action::ApplyNoNode),
        KeyCode::Char('r' | 'R' | 'к' | 'К' | '4') => Some(Action::Revert),
        KeyCode::Char('v' | 'V' | 'м' | 'М' | '5') => Some(Action::Verify),
        KeyCode::Char('p' | 'P' | 'з' | 'З' | '6') => Some(Action::AddPathModal),
        KeyCode::Char('s' | 'S' | 'ы' | 'Ы' | '1') | KeyCode::F(5) => Some(Action::Refresh),
        KeyCode::Up | KeyCode::Char('k' | 'K' | 'л' | 'Л') => Some(Action::MoveUp),
        KeyCode::Down | KeyCode::Char('j' | 'J' | 'о' | 'О') => Some(Action::MoveDown),
        KeyCode::Char('q' | 'Q' | 'й' | 'Й' | '0') | KeyCode::Esc => Some(Action::Quit),
        _ => None,
    }
}

fn panel_block<'a>(title: &'a str, border_color: Color, title_color: Color) -> Block<'a> {
    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(PANEL_BG).fg(STAR_TEXT));
    if !title.is_empty() {
        block = block.title(Span::styled(
            format!(" {title} "),
            Style::default().fg(title_color).add_modifier(Modifier::BOLD),
        ));
    }
    block
}

fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    // Заливаем весь экран космическим чёрным фоном
    frame.render_widget(Block::default().style(Style::default().bg(SPACE_BG)), area);

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(6),
            Constraint::Length(3),
        ])
        .split(area);

    draw_header(frame, root[0], app);

    let wide = area.width >= 96;
    let body = Layout::default()
        .direction(if wide { Direction::Horizontal } else { Direction::Vertical })
        .constraints(if wide {
            [Constraint::Percentage(52), Constraint::Percentage(48)]
        } else {
            [Constraint::Percentage(50), Constraint::Percentage(50)]
        })
        .split(root[1]);

    draw_targets(frame, body[0], app);
    draw_network(frame, body[1], app);
    draw_logs(frame, root[2], app);
    draw_footer(frame, root[3], app);

    if app.mode == InputMode::AddPath {
        draw_add_path_modal(frame, area, app);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let phase = app.aurora_phase();
    let (patched, existing) = app.target_counts();
    let patch_style = if !app.loaded_once {
        Style::default().fg(STAR_MUTED)
    } else if existing > 0 && patched == existing {
        Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD)
    } else if patched > 0 {
        Style::default().fg(STATUS_WARN).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(STAR_MUTED)
    };

    let mut line1_spans = vec![Span::raw(" ")];
    line1_spans.extend(gradient_spans(" ✦ AG-UNLOCKER ✦ ", phase, Some(PILL_BG), true));
    line1_spans.push(Span::styled(
        format!("  v{}", env!("CARGO_PKG_VERSION")),
        Style::default().fg(STAR_MUTED),
    ));
    line1_spans.push(Span::styled("  ·  ", Style::default().fg(STAR_FAINT)));
    line1_spans.push(Span::styled(std::env::consts::OS, Style::default().fg(STAR_MUTED)));
    line1_spans.push(Span::styled("  ·  ", Style::default().fg(STAR_FAINT)));
    let goals_text = if app.loaded_once {
        format!("Цели: {patched}/{existing} пропатчено")
    } else {
        "Цели: сканирование…".into()
    };
    line1_spans.push(Span::styled(goals_text, patch_style));

    if let Some(label) = &app.busy {
        let spin = STAR_SPINNER[app.tick % STAR_SPINNER.len()];
        line1_spans.push(Span::styled("  ·  ", Style::default().fg(STAR_FAINT)));
        line1_spans.push(Span::styled(
            format!("{spin} "),
            Style::default().fg(gemini_color(phase + 0.35)).add_modifier(Modifier::BOLD),
        ));
        line1_spans.push(Span::styled(
            label.as_str(),
            Style::default().fg(STAR_TEXT).add_modifier(Modifier::BOLD),
        ));
    } else {
        line1_spans.push(Span::styled("  ·  ", Style::default().fg(STAR_FAINT)));
        line1_spans.push(Span::styled("✦ Готов", Style::default().fg(STATUS_OK)));
    }

    let proc_span = if !app.loaded_once {
        Span::styled("· Проверка процессов…", Style::default().fg(STAR_MUTED))
    } else if app.running.is_empty() {
        Span::styled("● Процессы свободны", Style::default().fg(STATUS_OK))
    } else {
        Span::styled(
            format!("● Запущено: {}", format_running_summary(&app.running)),
            Style::default().fg(STATUS_WARN),
        )
    };

    let line2 = Line::from(vec![
        Span::raw(" "),
        proc_span,
        Span::styled("   │   ", Style::default().fg(BORDER_DIM)),
        Span::styled(
            format!("Данные: {}", shorten_home(&data_dir())),
            Style::default().fg(STAR_MUTED),
        ),
    ]);

    let border_col = gemini_color(phase);
    let block = panel_block("", border_col, border_col);
    frame.render_widget(Paragraph::new(vec![Line::from(line1_spans), line2]).block(block), area);
}

fn draw_targets(frame: &mut Frame, area: Rect, app: &mut App) {
    let phase = app.aurora_phase();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(4)])
        .split(area);

    let max_path_chars = chunks[0].width.saturating_sub(14) as usize;
    let items: Vec<ListItem> = if !app.loaded_once {
        let spin = STAR_SPINNER[app.tick % STAR_SPINNER.len()];
        vec![ListItem::new(Line::from(vec![
            Span::styled(format!("  {spin} "), Style::default().fg(gemini_color(phase))),
            Span::styled("Поиск файлов Antigravity…", Style::default().fg(STAR_MUTED)),
        ]))]
    } else {
        app.targets
            .iter()
            .map(|t| {
                let kind = match t.kind {
                    TargetKind::Binary => "BIN",
                    TargetKind::Js => "JS ",
                };
                let (dot, dot_col, detail, is_missing) = match &t.state {
                    TargetState::Patched(d) => ("●", STATUS_OK, format!("ПРОПАТЧЕН ({d})"), false),
                    TargetState::Unpatched(d) => ("●", STATUS_WARN, format!("НЕ ПРОПАТЧЕН ({d})"), false),
                    TargetState::Missing => ("○", STAR_FAINT, "нет файла".into(), true),
                    TargetState::Error(e) => ("●", STATUS_ERR, e.clone(), false),
                };
                let short = compact_path(&t.path, max_path_chars);
                let line = Line::from(vec![
                    Span::styled(dot, Style::default().fg(dot_col).add_modifier(Modifier::BOLD)),
                    Span::raw(" "),
                    Span::styled(kind, Style::default().fg(if is_missing { STAR_FAINT } else { gemini_color(phase + 0.15) })),
                    Span::raw(" "),
                    Span::styled(short, Style::default().fg(if is_missing { STAR_FAINT } else { STAR_TEXT })),
                ]);
                let sub = Line::from(vec![
                    Span::raw("      "),
                    Span::styled(detail, Style::default().fg(dot_col)),
                ]);
                ListItem::new(vec![line, sub])
            })
            .collect()
    };

    let list = List::new(items)
        .block(panel_block("Цели Antigravity (↑/↓)", BORDER_DIM, gemini_color(phase + 0.1)))
        .highlight_style(Style::default().bg(SELECT_BG).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(list, chunks[0], &mut app.list_state);

    let selected_text = app
        .list_state
        .selected()
        .and_then(|i| app.targets.get(i))
        .map(|t| t.path.display().to_string())
        .unwrap_or_else(|| "Нажмите [P]/[З], чтобы добавить папку или файл вручную".into());
    let detail = Paragraph::new(selected_text)
        .wrap(Wrap { trim: false })
        .style(Style::default().fg(STAR_MUTED))
        .block(panel_block("Полный путь", BORDER_DIM, STAR_MUTED));
    frame.render_widget(detail, chunks[1]);
}

fn draw_network(frame: &mut Frame, area: Rect, app: &App) {
    let phase = app.aurora_phase();
    let mut lines: Vec<Line> = Vec::new();

    if let Some(report) = &app.verify {
        lines.push(Line::from(vec![
            Span::styled("Итог: ", Style::default().fg(STAR_MUTED)),
            Span::styled(
                if report.ok { "ОК" } else { "ЕСТЬ ПРОБЛЕМЫ" },
                Style::default()
                    .fg(if report.ok { STATUS_OK } else { STATUS_ERR })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ·  {:.2} с", report.elapsed.as_secs_f64()),
                Style::default().fg(STAR_MUTED),
            ),
        ]));
        lines.push(Line::from(""));

        for h in &report.hosts {
            let (mark, col) = if h.cert_ok { ("✓", STATUS_OK) } else { ("✗", STATUS_ERR) };
            let ip_s = h.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".into());
            lines.push(Line::from(vec![
                Span::styled(format!("{mark} "), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(h.host, Style::default().fg(STAR_TEXT)),
                Span::styled(format!("  {ip_s}"), Style::default().fg(STAR_MUTED)),
            ]));
            if let Some(w) = &h.warning {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(w.as_str(), Style::default().fg(STATUS_WARN)),
                ]));
            }
            if let Some(hint) = &h.hint {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(hint.as_str(), Style::default().fg(STAR_MUTED)),
                ]));
            }
        }

        lines.push(Line::from(""));
        let ip4 = match &report.cf4 {
            Some(c) => format!("{}  ({} · {})", c.ip, c.loc, c.colo),
            None => "недоступен".into(),
        };
        let ip6 = match &report.cf6 {
            Some(c) => format!("{}  ({})", c.ip, c.loc),
            None => "не используется".into(),
        };
        let geo = report.google_country.as_deref().unwrap_or("не определена");

        lines.push(Line::from(vec![
            Span::styled("IPv4       ", Style::default().fg(STAR_MUTED)),
            Span::styled(ip4, Style::default().fg(STAR_TEXT)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("IPv6       ", Style::default().fg(STAR_MUTED)),
            Span::styled(ip6, Style::default().fg(STAR_MUTED)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Google Geo ", Style::default().fg(STAR_MUTED)),
            Span::styled(geo, Style::default().fg(gemini_color(phase + 0.45)).add_modifier(Modifier::BOLD)),
        ]));

        let probe_line = match &report.probe_result {
            Some(Ok(_)) if report.probe_ok => Line::from(vec![
                Span::styled("Проба API  ", Style::default().fg(STAR_MUTED)),
                Span::styled("HTTP 401 UNAUTHENTICATED ✓", Style::default().fg(STATUS_OK)),
            ]),
            Some(Ok(resp)) => Line::from(vec![
                Span::styled("Проба API  ", Style::default().fg(STAR_MUTED)),
                Span::styled(
                    format!("не 401: {}", resp.chars().take(48).collect::<String>()),
                    Style::default().fg(STATUS_WARN),
                ),
            ]),
            Some(Err(e)) => Line::from(vec![
                Span::styled("Проба API  ", Style::default().fg(STAR_MUTED)),
                Span::styled(format!("ошибка: {e}"), Style::default().fg(STATUS_ERR)),
            ]),
            None => Line::from(vec![
                Span::styled("Проба API  ", Style::default().fg(STAR_MUTED)),
                Span::styled("пропущена", Style::default().fg(STAR_FAINT)),
            ]),
        };
        lines.push(probe_line);

        for w in &report.geo_warnings {
            lines.push(Line::from(vec![
                Span::styled("! ", Style::default().fg(STATUS_ERR).add_modifier(Modifier::BOLD)),
                Span::styled(w.as_str(), Style::default().fg(STATUS_WARN)),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            "Системный DNS gate-хостов:",
            Style::default().fg(STAR_TEXT).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
        if app.dns.is_empty() {
            let spin = STAR_SPINNER[app.tick % STAR_SPINNER.len()];
            lines.push(Line::from(Span::styled(
                format!("  {spin} Загрузка DNS…"),
                Style::default().fg(STAR_MUTED),
            )));
        } else {
            for entry in &app.dns {
                let val = format_dns_ips(&entry.ips);
                let col = if entry.ips.is_empty() { STATUS_ERR } else { STATUS_OK };
                lines.push(Line::from(vec![
                    Span::styled("✦ ", Style::default().fg(col)),
                    Span::styled(entry.host, Style::default().fg(STAR_TEXT)),
                    Span::styled(format!("  {val}"), Style::default().fg(col)),
                ]));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Нажмите ", Style::default().fg(STAR_MUTED)),
            Span::styled(
                "V / М",
                Style::default().fg(gemini_color(phase + 0.5)).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " для полной параллельной проверки TLS, IPv4/IPv6, GeoIP Google и API 401.",
                Style::default().fg(STAR_MUTED),
            ),
        ]));
    }

    let (border_col, title_col) = match &app.verify {
        Some(r) if r.ok => (STATUS_OK, STATUS_OK),
        Some(_) => (STATUS_WARN, STATUS_WARN),
        None => (BORDER_DIM, gemini_color(phase + 0.3)),
    };

    let panel = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(panel_block("Сеть и диагностика", border_col, title_col));
    frame.render_widget(panel, area);
}

fn draw_logs(frame: &mut Frame, area: Rect, app: &App) {
    let visible = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(visible);
    let lines: Vec<Line> = app.logs[start..]
        .iter()
        .map(|entry| {
            let (icon, col, text_col) = match entry.level {
                LogLevel::Ok => ("✓", STATUS_OK, STAR_TEXT),
                LogLevel::Warn => ("!", STATUS_WARN, STAR_TEXT),
                LogLevel::Err => ("✗", STATUS_ERR, STAR_TEXT),
                LogLevel::Info => ("·", STAR_MUTED, STAR_MUTED),
            };
            Line::from(vec![
                Span::styled(format!(" {icon} "), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(entry.text.as_str(), Style::default().fg(text_col)),
            ])
        })
        .collect();

    frame.render_widget(
        Paragraph::new(lines).block(panel_block("Журнал действий", BORDER_DIM, STAR_MUTED)),
        area,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let phase = app.aurora_phase();
    let line = if app.mode == InputMode::AddPath {
        Line::from(vec![
            Span::styled(" Enter ", Style::default().fg(SPACE_BG).bg(STATUS_OK).add_modifier(Modifier::BOLD)),
            Span::styled(" Сохранить путь   ", Style::default().fg(STAR_TEXT)),
            Span::styled(" Esc ", Style::default().fg(SPACE_BG).bg(STATUS_WARN).add_modifier(Modifier::BOLD)),
            Span::styled(" Отмена", Style::default().fg(STAR_TEXT)),
        ])
    } else {
        let specs = [
            ("A/Ф", "Патч"),
            ("N/Т", "Без Node"),
            ("R/К", "Откат"),
            ("V/М", "Сеть"),
            ("P/З", "Путь"),
            ("S/Ы", "Обновить"),
            ("Q/Й", "Выход"),
        ];
        let mut spans = vec![Span::raw(" ")];
        for (i, (k, label)) in specs.into_iter().enumerate() {
            let key_col = gemini_color(phase + (i as f32) * 0.14);
            spans.push(Span::styled(
                format!(" {k} "),
                Style::default().fg(key_col).bg(PILL_BG).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(format!(" {label}  "), Style::default().fg(STAR_MUTED)));
        }
        Line::from(spans)
    };
    frame.render_widget(Paragraph::new(line).block(panel_block("", BORDER_DIM, STAR_MUTED)), area);
}

fn draw_add_path_modal(frame: &mut Frame, area: Rect, app: &App) {
    let phase = app.aurora_phase();
    let w = area.width.min(72);
    let h = area.height.min(7);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    let modal = Rect::new(x, y, w, h);

    frame.render_widget(Clear, modal);
    let accent = gemini_color(phase + 0.2);
    let text = vec![
        Line::from(Span::styled(
            "Введите путь к папке установки Antigravity или конкретному файлу:",
            Style::default().fg(STAR_MUTED),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("▸ ", Style::default().fg(accent)),
            Span::styled(&app.path_input, Style::default().fg(STAR_TEXT).add_modifier(Modifier::BOLD)),
            Span::styled("▌", Style::default().fg(accent)),
        ]),
    ];
    let block = panel_block("Добавить путь вручную", accent, accent);
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }).block(block), modal);
}

pub fn run() -> io::Result<()> {
    let mut terminal = ratatui::init();
    let res = run_loop(&mut terminal);
    ratatui::restore();
    res
}

fn run_loop(terminal: &mut ratatui::DefaultTerminal) -> io::Result<()> {
    let mut app = App::new_initial();
    app.trigger_refresh();

    let tick_rate = Duration::from_millis(120);
    let mut last_tick = Instant::now();

    while !app.should_quit {
        app.poll_worker();
        terminal.draw(|f| draw(f, &mut app))?;

        let timeout = tick_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key.code, key.modifiers);
                }
            }
        }
        if last_tick.elapsed() >= tick_rate {
            app.tick = app.tick.wrapping_add(1);
            last_tick = Instant::now();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn mock_app() -> App {
        let mut targets = vec![
            TargetStatus {
                kind: TargetKind::Binary,
                path: PathBuf::from("/Users/test/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
                state: TargetState::Missing,
            },
            TargetStatus {
                kind: TargetKind::Binary,
                path: PathBuf::from("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
                state: TargetState::Patched("ineligible=0  inexigible=28".into()),
            },
            TargetStatus {
                kind: TargetKind::Binary,
                path: PathBuf::from("/Users/test/.local/bin/agy"),
                state: TargetState::Unpatched("ineligible=30  inexigible=0".into()),
            },
        ];
        sort_targets(&mut targets);
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        App {
            targets,
            list_state,
            running: vec![
                "Antigravity".into(),
                "Antigravity Helper".into(),
                "Antigravity Helper (Renderer)".into(),
                "language_server".into(),
            ],
            dns: vec![DnsEntry {
                host: "daily-cloudcode-pa.googleapis.com",
                ips: vec![Ipv4Addr::new(172, 217, 113, 4), Ipv4Addr::new(172, 217, 114, 4)],
            }],
            verify: None,
            logs: vec![LogEntry { level: LogLevel::Ok, text: "Тестовая запись".into() }],
            busy: None,
            rx: None,
            tick: 3,
            mode: InputMode::Normal,
            path_input: String::new(),
            should_quit: false,
            loaded_once: true,
        }
    }

    #[test]
    fn test_hotkeys_latin_and_cyrillic() {
        let none = KeyModifiers::NONE;
        assert_eq!(map_key_to_action(KeyCode::Char('a'), none), Some(Action::Apply));
        assert_eq!(map_key_to_action(KeyCode::Char('Ф'), none), Some(Action::Apply));
        assert_eq!(map_key_to_action(KeyCode::Char('n'), none), Some(Action::ApplyNoNode));
        assert_eq!(map_key_to_action(KeyCode::Char('т'), none), Some(Action::ApplyNoNode));
        assert_eq!(map_key_to_action(KeyCode::Char('r'), none), Some(Action::Revert));
        assert_eq!(map_key_to_action(KeyCode::Char('к'), none), Some(Action::Revert));
        assert_eq!(map_key_to_action(KeyCode::Char('v'), none), Some(Action::Verify));
        assert_eq!(map_key_to_action(KeyCode::Char('М'), none), Some(Action::Verify));
        assert_eq!(map_key_to_action(KeyCode::Char('p'), none), Some(Action::AddPathModal));
        assert_eq!(map_key_to_action(KeyCode::Char('з'), none), Some(Action::AddPathModal));
        assert_eq!(map_key_to_action(KeyCode::Char('s'), none), Some(Action::Refresh));
        assert_eq!(map_key_to_action(KeyCode::Char('ы'), none), Some(Action::Refresh));
        assert_eq!(map_key_to_action(KeyCode::Char('q'), none), Some(Action::Quit));
        assert_eq!(map_key_to_action(KeyCode::Char('й'), none), Some(Action::Quit));
        assert_eq!(map_key_to_action(KeyCode::Esc, none), Some(Action::Quit));
        assert_eq!(
            map_key_to_action(KeyCode::Char('c'), KeyModifiers::CONTROL),
            Some(Action::Quit)
        );
        assert_eq!(map_key_to_action(KeyCode::Up, none), Some(Action::MoveUp));
        assert_eq!(map_key_to_action(KeyCode::Down, none), Some(Action::MoveDown));
    }

    #[test]
    fn test_polish_helpers_sorting_compact_path_processes_dns() {
        assert_eq!(
            format_running_summary(&[
                "Antigravity".into(),
                "Antigravity Helper".into(),
                "Antigravity Helper (Renderer)".into(),
                "language_server".into(),
            ]),
            "Antigravity (+2), language_server"
        );

        let p = PathBuf::from("/Applications/Antigravity.app/Contents/Resources/bin/language_server");
        let compacted = compact_path(&p, 38);
        assert!(compacted.chars().count() <= 38);
        assert!(compacted.ends_with("language_server"), "got: {compacted}");

        assert_eq!(
            format_dns_ips(&[Ipv4Addr::new(172, 217, 113, 4), Ipv4Addr::new(172, 217, 114, 4)]),
            "172.217.113.4 (+1)"
        );
        assert_eq!(format_dns_ips(&[Ipv4Addr::new(142, 251, 127, 95)]), "142.251.127.95");
        assert_eq!(format_dns_ips(&[]), "НЕ РАЗРЕШАЕТСЯ");

        let app = mock_app();
        assert!(matches!(app.targets[0].state, TargetState::Unpatched(_)));
        assert!(matches!(app.targets[1].state, TargetState::Patched(_)));
        assert!(matches!(app.targets[2].state, TargetState::Missing));
    }

    #[test]
    fn test_render_wide_narrow_and_modal_without_panic() {
        let mut app = mock_app();

        let backend = TestBackend::new(128, 34);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        let content: String = buf.content.iter().map(|c| c.symbol()).collect();
        assert!(content.contains("AG-UNLOCKER"));
        assert!(content.contains("Antigravity (+2), language_server"));
        assert!(content.contains("172.217.113.4 (+1)"));
        assert!(content.contains("Цели Antigravity"));
        assert!(content.contains("Сеть и диагностика"));
        assert!(content.contains("Журнал действий"));

        app.mode = InputMode::AddPath;
        app.path_input = "/Applications/Antigravity.app".into();
        let narrow = TestBackend::new(76, 28);
        let mut narrow_term = Terminal::new(narrow).unwrap();
        narrow_term.draw(|f| draw(f, &mut app)).unwrap();
        let nbuf = narrow_term.backend().buffer();
        let ncontent: String = nbuf.content.iter().map(|c| c.symbol()).collect();
        assert!(ncontent.contains("Добавить путь вручную"));
    }
}
