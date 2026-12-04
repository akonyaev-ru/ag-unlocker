use std::io;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::backup::{backup_dir, data_dir};
use crate::net::{check_dns_all, run_verify, DnsEntry, VerifyReport};
use crate::patch::{
    inspect_all_targets, patch_binary, patch_js, revert_file, TargetKind, TargetState, TargetStatus,
};
use crate::targets::{
    detect_running_targets, find_bin_targets, find_js_targets, save_custom_path, shorten_home,
};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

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
}

impl App {
    fn new_initial() -> Self {
        let targets = inspect_all_targets(&[]);
        let running = detect_running_targets();
        let mut list_state = ListState::default();
        if !targets.is_empty() {
            list_state.select(Some(0));
        }
        let mut logs = vec![LogEntry {
            level: LogLevel::Info,
            text: format!("Папка данных: {}", shorten_home(&data_dir())),
        }];
        if !running.is_empty() {
            logs.push(LogEntry {
                level: LogLevel::Warn,
                text: format!(
                    "Запущены процессы Antigravity ({}) — закройте их до или перезапустите после патча",
                    running.join(", ")
                ),
            });
        }
        Self {
            targets,
            list_state,
            running,
            dns: Vec::new(),
            verify: None,
            logs,
            busy: None,
            rx: None,
            tick: 0,
            mode: InputMode::Normal,
            path_input: String::new(),
            should_quit: false,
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
        self.start_worker("Обновление статуса и DNS…", || WorkerDone::Refresh {
            targets: inspect_all_targets(&[]),
            running: detect_running_targets(),
            dns: check_dns_all(),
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
            WorkerDone::Apply {
                targets: inspect_all_targets(&[]),
                running: detect_running_targets(),
                logs,
            }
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
            WorkerDone::Revert {
                targets: inspect_all_targets(&[]),
                running: detect_running_targets(),
                logs,
            }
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
            WorkerDone::AddPath {
                targets: inspect_all_targets(&[]),
                running: detect_running_targets(),
                entry,
            }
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
                self.targets = targets;
                self.running = running;
                self.dns = dns;
                self.clamp_selection();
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
        if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c' | 'C' | 'с' | 'С')) {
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

fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(7),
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
            [Constraint::Percentage(48), Constraint::Percentage(52)]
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
    let (patched, existing) = app.target_counts();
    let patch_style = if existing > 0 && patched == existing {
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
    } else if patched > 0 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };

    let proc_span = if app.running.is_empty() {
        Span::styled("● Процессы свободны", Style::default().fg(Color::Green))
    } else {
        Span::styled(
            format!("● Запущено: {}", app.running.join(", ")),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )
    };

    let busy_span = if let Some(label) = &app.busy {
        let spin = SPINNER[app.tick % SPINNER.len()];
        Span::styled(
            format!("  {spin} {label}"),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled("  ● Готов", Style::default().fg(Color::DarkGray))
    };

    let line1 = Line::from(vec![
        Span::styled(
            " ◈ AG-UNLOCKER ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("│ {} │ ", std::env::consts::OS),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(format!("Цели: {patched}/{existing} пропатчено"), patch_style),
        busy_span,
    ]);

    let line2 = Line::from(vec![
        Span::raw(" "),
        proc_span,
        Span::styled(
            format!("   │   Данные: {}", shorten_home(&data_dir())),
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let paragraph = Paragraph::new(vec![line1, line2]).block(block);
    frame.render_widget(paragraph, area);
}

fn draw_targets(frame: &mut Frame, area: Rect, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3)])
        .split(area);

    let items: Vec<ListItem> = app
        .targets
        .iter()
        .map(|t| {
            let kind = match t.kind {
                TargetKind::Binary => "BIN",
                TargetKind::Js => "JS ",
            };
            let (badge, badge_color, detail) = match &t.state {
                TargetState::Patched(d) => ("[OK]", Color::Green, format!("ПРОПАТЧЕН ({d})")),
                TargetState::Unpatched(d) => ("[!!]", Color::Yellow, format!("НЕ ПРОПАТЧЕН ({d})")),
                TargetState::Missing => ("[--]", Color::DarkGray, "нет файла".into()),
                TargetState::Error(e) => ("[ER]", Color::Red, e.clone()),
            };
            let short = shorten_home(&t.path);
            let line = Line::from(vec![
                Span::styled(badge, Style::default().fg(badge_color).add_modifier(Modifier::BOLD)),
                Span::raw(" "),
                Span::styled(kind, Style::default().fg(Color::Cyan)),
                Span::raw(" "),
                Span::styled(
                    short,
                    Style::default().fg(if matches!(t.state, TargetState::Missing) {
                        Color::DarkGray
                    } else {
                        Color::White
                    }),
                ),
            ]);
            let sub = Line::from(vec![
                Span::raw("         "),
                Span::styled(detail, Style::default().fg(badge_color)),
            ]);
            ListItem::new(vec![line, sub])
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .title(" Цели Antigravity (↑/↓) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(30, 41, 59))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(list, chunks[0], &mut app.list_state);

    let selected_text = app
        .list_state
        .selected()
        .and_then(|i| app.targets.get(i))
        .map(|t| t.path.display().to_string())
        .unwrap_or_else(|| "Цели не найдены — нажмите [P]/[З], чтобы добавить путь".into());
    let detail = Paragraph::new(selected_text)
        .style(Style::default().fg(Color::Gray))
        .block(
            Block::default()
                .title(" Полный путь ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
    frame.render_widget(detail, chunks[1]);
}

fn draw_network(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines: Vec<Line> = Vec::new();

    if let Some(report) = &app.verify {
        let status_line = Line::from(vec![
            Span::styled("Итог: ", Style::default().fg(Color::Gray)),
            Span::styled(
                if report.ok { "ОК" } else { "ЕСТЬ ПРОБЛЕМЫ" },
                Style::default()
                    .fg(if report.ok { Color::Green } else { Color::Red })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  ({:.2} с)", report.elapsed.as_secs_f64()),
                Style::default().fg(Color::DarkGray),
            ),
        ]);
        lines.push(status_line);
        lines.push(Line::from(""));

        for h in &report.hosts {
            let (mark, col) = if h.cert_ok {
                ("✓", Color::Green)
            } else {
                ("✗", Color::Red)
            };
            let ip_s = h.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".into());
            lines.push(Line::from(vec![
                Span::styled(format!("{mark} "), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(h.host, Style::default().fg(Color::White)),
                Span::styled(format!("  [{ip_s}]"), Style::default().fg(Color::Cyan)),
            ]));
            if let Some(w) = &h.warning {
                lines.push(Line::from(vec![
                    Span::raw("   "),
                    Span::styled(w.as_str(), Style::default().fg(Color::Yellow)),
                ]));
            }
            if let Some(hint) = &h.hint {
                lines.push(Line::from(vec![
                    Span::raw("   "),
                    Span::styled(hint.as_str(), Style::default().fg(Color::DarkGray)),
                ]));
            }
        }

        lines.push(Line::from(""));
        let ip4 = match &report.cf4 {
            Some(c) => format!("{}  loc={}  colo={}", c.ip, c.loc, c.colo),
            None => "недоступен".into(),
        };
        let ip6 = match &report.cf6 {
            Some(c) => format!("{}  loc={}", c.ip, c.loc),
            None => "нет / не используется".into(),
        };
        let geo = report.google_country.as_deref().unwrap_or("не определена");

        lines.push(Line::from(vec![
            Span::styled("IPv4: ", Style::default().fg(Color::Gray)),
            Span::styled(ip4, Style::default().fg(Color::White)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("IPv6: ", Style::default().fg(Color::Gray)),
            Span::styled(ip6, Style::default().fg(Color::White)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Google GeoIP: ", Style::default().fg(Color::Gray)),
            Span::styled(geo, Style::default().fg(Color::Cyan)),
        ]));

        let probe_line = match &report.probe_result {
            Some(Ok(_)) if report.probe_ok => Line::from(vec![
                Span::styled("Проба API: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    "HTTP 401 UNAUTHENTICATED (дошло до Google)",
                    Style::default().fg(Color::Green),
                ),
            ]),
            Some(Ok(resp)) => Line::from(vec![
                Span::styled("Проба API: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("неожиданный ответ: {}", resp.chars().take(60).collect::<String>()),
                    Style::default().fg(Color::Yellow),
                ),
            ]),
            Some(Err(e)) => Line::from(vec![
                Span::styled("Проба API: ", Style::default().fg(Color::Gray)),
                Span::styled(format!("ошибка: {e}"), Style::default().fg(Color::Red)),
            ]),
            None => Line::from(vec![
                Span::styled("Проба API: ", Style::default().fg(Color::Gray)),
                Span::styled("пропущена", Style::default().fg(Color::DarkGray)),
            ]),
        };
        lines.push(probe_line);

        for w in &report.geo_warnings {
            lines.push(Line::from(vec![
                Span::styled("! ", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
                Span::styled(w.as_str(), Style::default().fg(Color::Yellow)),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            "Системный DNS gate-хостов:",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        if app.dns.is_empty() {
            lines.push(Line::from(Span::styled(
                "  Загрузка DNS…",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            for entry in &app.dns {
                let val = if entry.ips.is_empty() {
                    "НЕ РАЗРЕШАЕТСЯ".into()
                } else {
                    entry.ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                };
                let col = if entry.ips.is_empty() { Color::Red } else { Color::Green };
                lines.push(Line::from(vec![
                    Span::styled(format!("  {} ", entry.host), Style::default().fg(Color::White)),
                    Span::styled(format!("→ {val}"), Style::default().fg(col)),
                ]));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Нажмите ", Style::default().fg(Color::Gray)),
            Span::styled("[V]/[М]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled(
                " для полной параллельной проверки TLS, IPv4/IPv6, GeoIP Google и API 401.",
                Style::default().fg(Color::Gray),
            ),
        ]));
    }

    let border_col = match &app.verify {
        Some(r) if r.ok => Color::Green,
        Some(_) => Color::Yellow,
        None => Color::Blue,
    };

    let panel = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .title(" Сеть и диагностика ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_col)),
        );
    frame.render_widget(panel, area);
}

fn draw_logs(frame: &mut Frame, area: Rect, app: &App) {
    let visible = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(visible);
    let lines: Vec<Line> = app.logs[start..]
        .iter()
        .map(|entry| {
            let (icon, col) = match entry.level {
                LogLevel::Ok => ("✓", Color::Green),
                LogLevel::Warn => ("!", Color::Yellow),
                LogLevel::Err => ("✗", Color::Red),
                LogLevel::Info => ("·", Color::Cyan),
            };
            Line::from(vec![
                Span::styled(format!(" {icon} "), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(entry.text.as_str(), Style::default().fg(Color::White)),
            ])
        })
        .collect();

    let block = Block::default()
        .title(" Журнал действий ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let line = if app.mode == InputMode::AddPath {
        Line::from(vec![
            Span::styled(" Enter ", Style::default().fg(Color::Black).bg(Color::Green)),
            Span::raw(" Сохранить путь   "),
            Span::styled(" Esc ", Style::default().fg(Color::Black).bg(Color::Yellow)),
            Span::raw(" Отмена"),
        ])
    } else {
        Line::from(
            [
                hotkey("A/Ф", "Патч"),
                hotkey("N/Т", "Без Node"),
                hotkey("R/К", "Откат"),
                hotkey("V/М", "Сеть"),
                hotkey("P/З", "Путь"),
                hotkey("S/Ы", "Обновить"),
                hotkey("Q/Й", "Выход"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
        )
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(Paragraph::new(line).block(block), area);
}

fn hotkey<'a>(keys: &'a str, label: &'a str) -> [Span<'a>; 2] {
    [
        Span::styled(
            format!(" {keys} "),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" {label}  "), Style::default().fg(Color::White)),
    ]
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
            Style::default().fg(Color::Gray),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("▸ ", Style::default().fg(Color::Cyan)),
            Span::styled(&app.path_input, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            Span::styled("▌", Style::default().fg(Color::Cyan)),
        ]),
    ];
    let block = Block::default()
        .title(" Добавить путь вручную ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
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

    let tick_rate = Duration::from_millis(100);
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
    use std::path::PathBuf;

    fn mock_app() -> App {
        let targets = vec![
            TargetStatus {
                kind: TargetKind::Binary,
                path: PathBuf::from("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
                state: TargetState::Patched("ineligible=0  inexigible=3".into()),
            },
            TargetStatus {
                kind: TargetKind::Js,
                path: PathBuf::from("/Applications/Antigravity IDE.app/Contents/Resources/app/out/main.js"),
                state: TargetState::Unpatched("оригинал".into()),
            },
        ];
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        App {
            targets,
            list_state,
            running: vec!["Antigravity".into()],
            dns: Vec::new(),
            verify: None,
            logs: vec![LogEntry { level: LogLevel::Ok, text: "Тестовая запись".into() }],
            busy: None,
            rx: None,
            tick: 0,
            mode: InputMode::Normal,
            path_input: String::new(),
            should_quit: false,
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
    fn test_render_wide_narrow_and_modal_without_panic() {
        let mut app = mock_app();

        // Широкий экран
        let backend = TestBackend::new(120, 36);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        let content: String = buf.content.iter().map(|c| c.symbol()).collect();
        assert!(content.contains("AG-UNLOCKER"));
        assert!(content.contains("Цели Antigravity"));
        assert!(content.contains("Сеть и диагностика"));
        assert!(content.contains("Журнал действий"));

        // Узкий экран + модальное окно ввода пути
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
