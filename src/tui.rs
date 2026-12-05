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
    Block, BorderType, Borders, Cell, Clear, Padding, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

use crate::backup::{backup_dir, data_dir};
use crate::banner::{header_height, render_header, SPACE_BG};
use crate::net::{check_dns_all, run_verify, DnsEntry, VerifyReport};
use crate::patch::{
    inspect_all_targets, patch_binary, patch_js, revert_file, TargetKind, TargetState, TargetStatus,
};
use crate::targets::{
    detect_running_targets, find_bin_targets, find_js_targets, save_custom_path, shorten_home,
    stop_target_processes,
};
use crate::watch::{
    autostart_disable, autostart_enable, autostart_status, toggle_auto_kill, AutostartStatus,
};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

// Чистая спокойная палитра: космический чёрный фон + белый/серый текст, цвет только на логотипе и статусах
const SELECT_BG: Color = Color::Rgb(24, 30, 44);
const KEY_BG: Color = Color::Rgb(30, 36, 52);
const FRAME: Color = Color::Rgb(44, 50, 68);
const TITLE_TEXT: Color = Color::Rgb(203, 213, 225);
const STAR_TEXT: Color = Color::Rgb(236, 240, 248);
const STAR_MUTED: Color = Color::Rgb(138, 150, 174);
const STAR_FAINT: Color = Color::Rgb(78, 88, 110);
const STATUS_OK: Color = Color::Rgb(74, 222, 128);
const STATUS_WARN: Color = Color::Rgb(251, 191, 36);
const STATUS_ERR: Color = Color::Rgb(248, 113, 113);
const COOL: Color = Color::Rgb(125, 211, 252);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Apply,
    ApplyNoNode,
    Revert,
    KillProcesses,
    ToggleAutostart,
    ToggleAutoKill,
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
        autostart: AutostartStatus,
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
    Kill {
        running: Vec<String>,
        entry: LogEntry,
    },
    Autostart {
        status: AutostartStatus,
        entry: LogEntry,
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
    table_state: TableState,
    running: Vec<String>,
    autostart: AutostartStatus,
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

/// Сортирует цели: существующие (сначала не пропатченные и ошибки, затем пропатченные) наверху, отсутствующие — внизу.
pub fn sort_targets(targets: &mut [TargetStatus]) {
    targets.sort_by_key(|t| match &t.state {
        TargetState::Unpatched(_) => 0u8,
        TargetState::Error(_) => 1u8,
        TargetState::Patched(_) => 2u8,
        TargetState::Missing => 3u8,
    });
}

/// Группирует хелперы `Antigravity Helper*`, чтобы статус оставался компактным.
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
        [] => "не разрешается".into(),
        [only] => only.to_string(),
        [first, rest @ ..] => format!("{first} (+{})", rest.len()),
    }
}

impl App {
    /// Мгновенный старт без синхронного чтения тяжёлых бинарников на главном потоке.
    fn new_initial() -> Self {
        Self {
            targets: Vec::new(),
            table_state: TableState::default(),
            running: Vec::new(),
            autostart: AutostartStatus { enabled: false, auto_kill: false, detail: String::new() },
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
            self.table_state.select(None);
        } else {
            let idx = self.table_state.selected().unwrap_or(0).min(self.targets.len() - 1);
            self.table_state.select(Some(idx));
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.targets.is_empty() {
            self.table_state.select(None);
            return;
        }
        let len = self.targets.len() as isize;
        let cur = self.table_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len) as usize;
        self.table_state.select(Some(next));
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
                autostart: autostart_status(),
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

    fn trigger_kill(&mut self) {
        self.start_worker("Закрытие процессов Antigravity…", || {
            let report = stop_target_processes(Duration::from_millis(3500));
            let level = if !report.ok {
                LogLevel::Err
            } else if report.closed > 0 {
                LogLevel::Ok
            } else {
                LogLevel::Info
            };
            WorkerDone::Kill {
                running: detect_running_targets(),
                entry: LogEntry { level, text: format!("Процессы: {}", report.message) },
            }
        });
    }

    fn trigger_toggle_autostart(&mut self) {
        let currently_on = self.autostart.enabled;
        let label = if currently_on {
            "Отключение фонового автопатчера…"
        } else {
            "Включение фонового автопатчера…"
        };
        self.start_worker(label, move || {
            let res = if currently_on { autostart_disable() } else { autostart_enable(None, None) };
            let level = if res.ok { LogLevel::Ok } else { LogLevel::Err };
            WorkerDone::Autostart {
                status: autostart_status(),
                entry: LogEntry { level, text: res.message },
            }
        });
    }

    fn trigger_toggle_auto_kill(&mut self) {
        self.start_worker("Переключение авто-kill для автопатчера…", || {
            let res = toggle_auto_kill();
            let level = if res.ok { LogLevel::Ok } else { LogLevel::Err };
            WorkerDone::Autostart {
                status: autostart_status(),
                entry: LogEntry { level, text: res.message },
            }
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
            WorkerDone::Refresh { targets, running, dns, autostart } => {
                let first_load = !self.loaded_once;
                self.loaded_once = true;
                self.targets = targets;
                self.running = running;
                self.dns = dns;
                self.autostart = autostart;
                self.clamp_selection();
                if first_load && !self.running.is_empty() {
                    let summary = format_running_summary(&self.running);
                    self.push_log(
                        LogLevel::Warn,
                        format!("Запущены процессы ({summary}) — закройте (K/Л) до патча или перезапустите после"),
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
            WorkerDone::Kill { running, entry } => {
                self.running = running;
                self.push_log(entry.level, entry.text);
            }
            WorkerDone::Autostart { status, entry } => {
                self.autostart = status;
                self.push_log(entry.level, entry.text);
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
            Action::KillProcesses => self.trigger_kill(),
            Action::ToggleAutostart => self.trigger_toggle_autostart(),
            Action::ToggleAutoKill => self.trigger_toggle_auto_kill(),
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

    fn header_status_spans(&self) -> Vec<Span<'static>> {
        let mut spans = Vec::new();
        if let Some(label) = &self.busy {
            let spin = SPINNER[self.tick % SPINNER.len()];
            spans.push(Span::styled(format!("{spin} "), Style::default().fg(COOL)));
            spans.push(Span::styled(label.clone(), Style::default().fg(STAR_TEXT)));
        } else {
            spans.push(Span::styled("● ", Style::default().fg(STATUS_OK)));
            spans.push(Span::styled("Готов", Style::default().fg(STATUS_OK)));
        }
        spans.push(Span::styled(
            format!("  ·  {}", std::env::consts::OS),
            Style::default().fg(STAR_MUTED),
        ));
        if self.loaded_once {
            let (patched, existing) = self.target_counts();
            let col = if existing > 0 && patched == existing {
                STATUS_OK
            } else if patched > 0 {
                STATUS_WARN
            } else {
                STAR_MUTED
            };
            spans.push(Span::styled("  ·  ", Style::default().fg(STAR_FAINT)));
            spans.push(Span::styled(
                format!("Цели: {patched}/{existing} пропатчено"),
                Style::default().fg(col),
            ));
        }
        spans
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
        KeyCode::Char('k' | 'K' | 'л' | 'Л' | '7') => Some(Action::KillProcesses),
        KeyCode::Char('w' | 'W' | 'ц' | 'Ц' | '8') => Some(Action::ToggleAutostart),
        KeyCode::Char('x' | 'X' | 'ч' | 'Ч' | '9') => Some(Action::ToggleAutoKill),
        KeyCode::Up => Some(Action::MoveUp),
        KeyCode::Down => Some(Action::MoveDown),
        KeyCode::Char('q' | 'Q' | 'й' | 'Й' | '0') | KeyCode::Esc => Some(Action::Quit),
        _ => None,
    }
}

fn panel_block<'a>(title: &'a str, border_color: Color, title_color: Color) -> Block<'a> {
    Block::default()
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(title_color).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(SPACE_BG).fg(STAR_TEXT))
}

fn log_panel_height(total_height: u16) -> u16 {
    if total_height >= 34 {
        6
    } else if total_height >= 26 {
        5
    } else if total_height >= 22 {
        4
    } else {
        0
    }
}

fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(SPACE_BG)), area);

    let w = area.width as usize;
    let h = area.height;
    let wide = area.width >= 96;
    let log_h = log_panel_height(h);

    let min_body = if wide { 10 } else { 12 };
    let allow_tall = h >= header_height(w, true) + log_h + min_body + 2;
    let head_h = header_height(w, allow_tall);

    let mut constraints = vec![Constraint::Length(head_h), Constraint::Min(6)];
    if log_h > 0 {
        constraints.push(Constraint::Length(log_h));
    }
    constraints.push(Constraint::Length(1));
    constraints.push(Constraint::Length(1));

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    // 1. Чистая открытая шапка: логотип Antigravity + обычный текст AG-Unlocker
    let header_lines = render_header(
        w,
        allow_tall,
        app.tick,
        env!("CARGO_PKG_VERSION"),
        app.header_status_spans(),
    );
    frame.render_widget(
        Paragraph::new(header_lines).style(Style::default().bg(SPACE_BG)),
        root[0],
    );

    // 2. Тело: 2 спокойные панели рядом (или друг над другом на узком экране)
    let body_area = root[1];
    let (targets_area, side_area) = if wide {
        let side_w = if area.width >= 120 { 50 } else { 42 };
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(30), Constraint::Length(side_w)])
            .split(body_area);
        (cols[0], cols[1])
    } else {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(body_area);
        (rows[1], rows[0])
    };

    draw_targets_panel(frame, targets_area, app);
    draw_status_panel(frame, side_area, app);

    // 3. Панель журнала
    let (toast_idx, footer_idx) = if log_h > 0 {
        draw_log_panel(frame, root[2], app);
        (3, 4)
    } else {
        (2, 3)
    };

    // 4. Открытые строка пути и подвал клавиш
    draw_status_line(frame, root[toast_idx], app, log_h == 0);
    draw_footer_line(frame, root[footer_idx], app);

    if app.mode == InputMode::AddPath {
        draw_add_path_modal(frame, area, app);
    }
}

fn draw_targets_panel(frame: &mut Frame, area: Rect, app: &mut App) {
    let inner_w = area.width.saturating_sub(4) as usize;
    // 2 (▸ ) + 2 (#) + 2 (gap) + 2 (gap) + 4 (ТИП) + 2 (gap) + 16 (СОСТОЯНИЕ) + запас = 33
    let path_col_w = inner_w.saturating_sub(33).max(16);

    let header = Row::new(vec![
        Cell::from("#").style(Style::default().fg(STAR_MUTED)),
        Cell::from("ФАЙЛ").style(Style::default().fg(STAR_MUTED).add_modifier(Modifier::BOLD)),
        Cell::from("ТИП").style(Style::default().fg(STAR_MUTED).add_modifier(Modifier::BOLD)),
        Cell::from("СОСТОЯНИЕ").style(Style::default().fg(STAR_MUTED).add_modifier(Modifier::BOLD)),
    ]);

    let rows: Vec<Row> = if !app.loaded_once {
        let spin = SPINNER[app.tick % SPINNER.len()];
        vec![Row::new(vec![
            Cell::from(""),
            Cell::from(Line::from(vec![
                Span::styled(format!("{spin} "), Style::default().fg(COOL)),
                Span::styled("Поиск файлов Antigravity…", Style::default().fg(STAR_MUTED)),
            ])),
            Cell::from(""),
            Cell::from(""),
        ])]
    } else {
        app.targets
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let kind = match t.kind {
                    TargetKind::Binary => "BIN",
                    TargetKind::Js => "JS",
                };
                let (status_text, status_col, is_missing) = match &t.state {
                    TargetState::Patched(_) => ("● пропатчен", STATUS_OK, false),
                    TargetState::Unpatched(_) => ("● не пропатчен", STATUS_WARN, false),
                    TargetState::Missing => ("○ нет файла", STAR_FAINT, true),
                    TargetState::Error(_) => ("✕ ошибка", STATUS_ERR, false),
                };
                let path_str = compact_path(&t.path, path_col_w);
                let path_style = if is_missing {
                    Style::default().fg(STAR_FAINT)
                } else {
                    Style::default().fg(STAR_TEXT)
                };
                let kind_style = if is_missing {
                    Style::default().fg(STAR_FAINT)
                } else {
                    Style::default().fg(STAR_MUTED)
                };
                Row::new(vec![
                    Cell::from(format!("{}", i + 1)).style(Style::default().fg(STAR_MUTED)),
                    Cell::from(path_str).style(path_style),
                    Cell::from(kind).style(kind_style),
                    Cell::from(status_text).style(Style::default().fg(status_col)),
                ])
            })
            .collect()
    };

    let (patched, existing) = app.target_counts();
    let title = if app.loaded_once {
        format!("ЦЕЛИ · {patched}/{existing}")
    } else {
        "ЦЕЛИ".into()
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Min(16),
            Constraint::Length(4),
            Constraint::Length(16),
        ],
    )
    .header(header)
    .column_spacing(2)
    .block(panel_block(&title, FRAME, TITLE_TEXT))
    .row_highlight_style(Style::default().bg(SELECT_BG).add_modifier(Modifier::BOLD))
    .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut app.table_state);
}

fn draw_status_panel(frame: &mut Frame, area: Rect, app: &App) {
    let inner_w = area.width.saturating_sub(4) as usize;
    let mut lines: Vec<Line> = Vec::new();

    // Компактная сводка процессов
    let proc_line = if !app.loaded_once {
        Line::from(vec![
            Span::styled("Процессы   ", Style::default().fg(STAR_MUTED)),
            Span::styled("проверка…", Style::default().fg(STAR_FAINT)),
        ])
    } else if app.running.is_empty() {
        Line::from(vec![
            Span::styled("Процессы   ", Style::default().fg(STAR_MUTED)),
            Span::styled("свободны", Style::default().fg(STATUS_OK)),
        ])
    } else {
        Line::from(vec![
            Span::styled("Процессы   ", Style::default().fg(STAR_MUTED)),
            Span::styled(format_running_summary(&app.running), Style::default().fg(STATUS_WARN)),
        ])
    };
    lines.push(proc_line);

    let auto_line = if !app.loaded_once {
        Line::from(vec![
            Span::styled("Автопатч   ", Style::default().fg(STAR_MUTED)),
            Span::styled("проверка…", Style::default().fg(STAR_FAINT)),
        ])
    } else if app.autostart.enabled {
        let (mode_s, mode_col, hint) = if app.autostart.auto_kill {
            ("авто-kill", STATUS_WARN, " (X: мягко)")
        } else {
            ("бережный", STATUS_OK, " (X: kill)")
        };
        Line::from(vec![
            Span::styled("Автопатч   ", Style::default().fg(STAR_MUTED)),
            Span::styled("вкл", Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD)),
            Span::styled(" · ", Style::default().fg(STAR_FAINT)),
            Span::styled(mode_s, Style::default().fg(mode_col)),
            Span::styled(hint, Style::default().fg(STAR_FAINT)),
        ])
    } else {
        let mode_hint = if app.autostart.auto_kill { " · авто-kill" } else { "" };
        Line::from(vec![
            Span::styled("Автопатч   ", Style::default().fg(STAR_MUTED)),
            Span::styled("выкл", Style::default().fg(STAR_MUTED)),
            Span::styled(format!("{mode_hint}  (W: вкл)"), Style::default().fg(STAR_FAINT)),
        ])
    };
    lines.push(auto_line);

    lines.push(Line::from(Span::styled(
        "─".repeat(inner_w.max(8)),
        Style::default().fg(FRAME),
    )));

    // Сетевой блок: либо полный verify, либо компактный DNS
    if let Some(report) = &app.verify {
        lines.push(Line::from(vec![
            Span::styled("Сеть       ", Style::default().fg(STAR_MUTED)),
            Span::styled(
                if report.ok { "ОК" } else { "есть проблемы" },
                Style::default()
                    .fg(if report.ok { STATUS_OK } else { STATUS_ERR })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ({:.2} с)", report.elapsed.as_secs_f64()),
                Style::default().fg(STAR_MUTED),
            ),
        ]));

        for h in &report.hosts {
            let (mark, col) = if h.cert_ok { ("✓", STATUS_OK) } else { ("✕", STATUS_ERR) };
            let ip_s = h.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".into());
            let short_host = h.host.strip_suffix(".googleapis.com").unwrap_or(h.host);
            lines.push(Line::from(vec![
                Span::styled(format!("{mark} "), Style::default().fg(col)),
                Span::styled(format!("{short_host:<18} "), Style::default().fg(STAR_TEXT)),
                Span::styled(ip_s, Style::default().fg(STAR_MUTED)),
            ]));
            if let Some(w) = &h.warning {
                lines.push(Line::from(Span::styled(format!("  ! {w}"), Style::default().fg(STATUS_WARN))));
            }
        }

        let ip4 = match &report.cf4 {
            Some(c) => format!("{} ({}·{})", c.ip, c.loc, c.colo),
            None => "недоступен".into(),
        };
        let geo = report.google_country.as_deref().unwrap_or("—");
        lines.push(Line::from(vec![
            Span::styled("IPv4       ", Style::default().fg(STAR_MUTED)),
            Span::styled(ip4, Style::default().fg(STAR_TEXT)),
        ]));
        if let Some(c6) = &report.cf6 {
            lines.push(Line::from(vec![
                Span::styled("IPv6       ", Style::default().fg(STAR_MUTED)),
                Span::styled(format!("{} ({})", c6.ip, c6.loc), Style::default().fg(STAR_MUTED)),
            ]));
        }
        lines.push(Line::from(vec![
            Span::styled("GeoIP      ", Style::default().fg(STAR_MUTED)),
            Span::styled(geo, Style::default().fg(STAR_TEXT).add_modifier(Modifier::BOLD)),
        ]));
        let api_span = match &report.probe_result {
            Some(Ok(_)) if report.probe_ok => {
                Span::styled("401 UNAUTHENTICATED ✓", Style::default().fg(STATUS_OK))
            }
            Some(Ok(_)) => Span::styled("неожиданный ответ", Style::default().fg(STATUS_WARN)),
            Some(Err(_)) => Span::styled("ошибка запроса", Style::default().fg(STATUS_ERR)),
            None => Span::styled("пропущена", Style::default().fg(STAR_FAINT)),
        };
        lines.push(Line::from(vec![
            Span::styled("API проба  ", Style::default().fg(STAR_MUTED)),
            api_span,
        ]));
        for w in &report.geo_warnings {
            lines.push(Line::from(Span::styled(format!("! {w}"), Style::default().fg(STATUS_WARN))));
        }
    } else {
        if app.dns.is_empty() {
            let spin = SPINNER[app.tick % SPINNER.len()];
            lines.push(Line::from(Span::styled(
                format!("{spin} Проверка системного DNS…"),
                Style::default().fg(STAR_MUTED),
            )));
        } else {
            for entry in &app.dns {
                let val = format_dns_ips(&entry.ips);
                let col = if entry.ips.is_empty() { STATUS_ERR } else { STATUS_OK };
                let short_host = entry.host.strip_suffix(".googleapis.com").unwrap_or(entry.host);
                lines.push(Line::from(vec![
                    Span::styled("› ", Style::default().fg(STAR_MUTED)),
                    Span::styled(format!("{short_host:<18} "), Style::default().fg(STAR_TEXT)),
                    Span::styled(val, Style::default().fg(col)),
                ]));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Нажмите ", Style::default().fg(STAR_MUTED)),
            Span::styled("V/М", Style::default().fg(STAR_TEXT).add_modifier(Modifier::BOLD)),
            Span::styled(" для проверки TLS и GeoIP", Style::default().fg(STAR_MUTED)),
        ]));
    }

    let (border_col, title_col) = match &app.verify {
        Some(r) if r.ok => (STATUS_OK, STATUS_OK),
        Some(_) => (STATUS_WARN, STATUS_WARN),
        None => (FRAME, TITLE_TEXT),
    };

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(panel_block("СТАТУС И СЕТЬ", border_col, title_col)),
        area,
    );
}

fn draw_log_panel(frame: &mut Frame, area: Rect, app: &App) {
    let visible = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(visible);
    let lines: Vec<Line> = app.logs[start..]
        .iter()
        .map(|entry| {
            let (mark, col, text_col) = match entry.level {
                LogLevel::Ok => ("✓", STATUS_OK, STAR_TEXT),
                LogLevel::Warn => ("!", STATUS_WARN, STATUS_WARN),
                LogLevel::Err => ("✕", STATUS_ERR, STATUS_ERR),
                LogLevel::Info => ("›", STAR_MUTED, STAR_MUTED),
            };
            Line::from(vec![
                Span::styled(format!("{mark} "), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(entry.text.as_str(), Style::default().fg(text_col)),
            ])
        })
        .collect();

    frame.render_widget(
        Paragraph::new(lines).block(panel_block("ЖУРНАЛ", FRAME, STAR_MUTED)),
        area,
    );
}

fn draw_status_line(frame: &mut Frame, area: Rect, app: &App, show_last_log: bool) {
    let line = if show_last_log {
        if let Some(last) = app.logs.last() {
            Line::from(vec![
                Span::raw("  "),
                Span::styled(last.text.as_str(), Style::default().fg(STAR_MUTED)),
            ])
        } else {
            Line::from("")
        }
    } else if let Some(sel) = app.table_state.selected().and_then(|i| app.targets.get(i)) {
        let detail = match &sel.state {
            TargetState::Patched(d) | TargetState::Unpatched(d) => format!("  ·  {d}"),
            TargetState::Error(e) => format!("  ·  {e}"),
            TargetState::Missing => String::new(),
        };
        Line::from(vec![
            Span::styled("  Путь: ", Style::default().fg(STAR_FAINT)),
            Span::styled(sel.path.display().to_string(), Style::default().fg(STAR_MUTED)),
            Span::styled(detail, Style::default().fg(STAR_FAINT)),
        ])
    } else {
        Line::from(vec![
            Span::styled("  Данные: ", Style::default().fg(STAR_FAINT)),
            Span::styled(shorten_home(&data_dir()), Style::default().fg(STAR_MUTED)),
        ])
    };
    frame.render_widget(Paragraph::new(line).style(Style::default().bg(SPACE_BG)), area);
}

fn draw_footer_line(frame: &mut Frame, area: Rect, app: &App) {
    let max_w = area.width as usize;

    let line = if app.mode == InputMode::AddPath {
        Line::from(vec![
            Span::raw(" "),
            Span::styled(" Enter ", Style::default().fg(SPACE_BG).bg(STATUS_OK).add_modifier(Modifier::BOLD)),
            Span::styled(" сохранить   ", Style::default().fg(STAR_MUTED)),
            Span::styled(" Esc ", Style::default().fg(SPACE_BG).bg(STATUS_WARN).add_modifier(Modifier::BOLD)),
            Span::styled(" отмена", Style::default().fg(STAR_MUTED)),
        ])
    } else {
        let specs = [
            ("A/Ф", "патч"),
            ("R/К", "откат"),
            ("K/Л", "закрыть"),
            ("W/Ц", "автопатч"),
            ("V/М", "сеть"),
            ("P/З", "путь"),
            ("S/Ы", "обновить"),
            ("N/Т", "без node"),
            ("Q/Й", "выход"),
        ];
        let mut spans = vec![Span::raw(" ")];
        let mut used = 1usize;
        for (k, label) in specs {
            let chunk = k.chars().count() + label.chars().count() + 5;
            if used + chunk > max_w {
                break;
            }
            spans.push(Span::styled(
                format!(" {k} "),
                Style::default().fg(STAR_TEXT).bg(KEY_BG).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(format!(" {label}  "), Style::default().fg(STAR_MUTED)));
            used += chunk;
        }
        Line::from(spans)
    };
    frame.render_widget(Paragraph::new(line).style(Style::default().bg(SPACE_BG)), area);
}

fn draw_add_path_modal(frame: &mut Frame, area: Rect, app: &App) {
    let w = area.width.min(72);
    let h = area.height.min(7);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    let modal = Rect::new(x, y, w, h);

    frame.render_widget(Clear, modal);
    let text = vec![
        Line::from(Span::styled(
            "Введите путь к папке установки Antigravity или конкретному файлу:",
            Style::default().fg(STAR_MUTED),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("▸ ", Style::default().fg(STAR_TEXT)),
            Span::styled(&app.path_input, Style::default().fg(STAR_TEXT).add_modifier(Modifier::BOLD)),
            Span::styled("▌", Style::default().fg(COOL)),
        ]),
    ];
    let block = panel_block("ДОБАВИТЬ ПУТЬ", TITLE_TEXT, TITLE_TEXT);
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
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        App {
            targets,
            table_state,
            running: vec![
                "Antigravity".into(),
                "Antigravity Helper".into(),
                "Antigravity Helper (Renderer)".into(),
                "language_server".into(),
            ],
            autostart: AutostartStatus {
                enabled: false,
                auto_kill: false,
                detail: "отключён".into(),
            },
            dns: vec![DnsEntry {
                host: "daily-cloudcode-pa.googleapis.com",
                ips: vec![Ipv4Addr::new(172, 217, 113, 4), Ipv4Addr::new(172, 217, 114, 4)],
            }],
            verify: None,
            logs: vec![LogEntry { level: LogLevel::Ok, text: "Тестовая запись".into() }],
            busy: None,
            rx: None,
            tick: 0,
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
        assert_eq!(map_key_to_action(KeyCode::Char('k'), none), Some(Action::KillProcesses));
        assert_eq!(map_key_to_action(KeyCode::Char('Л'), none), Some(Action::KillProcesses));
        assert_eq!(map_key_to_action(KeyCode::Char('w'), none), Some(Action::ToggleAutostart));
        assert_eq!(map_key_to_action(KeyCode::Char('Ц'), none), Some(Action::ToggleAutostart));
        assert_eq!(map_key_to_action(KeyCode::Char('x'), none), Some(Action::ToggleAutoKill));
        assert_eq!(map_key_to_action(KeyCode::Char('Ч'), none), Some(Action::ToggleAutoKill));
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
        assert_eq!(format_dns_ips(&[]), "не разрешается");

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
        assert!(content.contains("AG-Unlocker"));
        assert!(content.contains("Снятие клиентской блокировки Google Antigravity"));
        assert!(content.contains("ЦЕЛИ"));
        assert!(content.contains("СТАТУС И СЕТЬ"));
        assert!(content.contains("ЖУРНАЛ"));
        assert!(content.contains("language_server"));
        assert!(content.contains("Antigravity (+2), language_server"));
        assert!(content.contains("Автопатч"));
        assert!(content.contains("172.217.113.4 (+1)"));

        app.mode = InputMode::AddPath;
        app.path_input = "/Applications/Antigravity.app".into();
        let narrow = TestBackend::new(76, 28);
        let mut narrow_term = Terminal::new(narrow).unwrap();
        narrow_term.draw(|f| draw(f, &mut app)).unwrap();
        let nbuf = narrow_term.backend().buffer();
        let ncontent: String = nbuf.content.iter().map(|c| c.symbol()).collect();
        assert!(ncontent.contains("ДОБАВИТЬ ПУТЬ"));
    }
}
