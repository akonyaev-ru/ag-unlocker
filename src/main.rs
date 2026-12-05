mod backup;
mod banner;
mod net;
mod patch;
mod targets;
mod tui;
mod watch;

use std::env;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use crate::backup::{backup_dir, data_dir};
use crate::net::{check_dns_all, run_verify};
use crate::patch::{
    inspect_all_targets, patch_binary, patch_js, revert_file, TargetKind, TargetState,
};
use crate::targets::{
    detect_running_targets, find_bin_targets, find_js_targets, parse_extra_paths, save_custom_path,
    stop_target_processes,
};
use crate::watch::{
    autostart_disable, autostart_enable, autostart_status, run_watch_loop, run_watch_pass,
    watch_log_path, WatchConfig,
};

#[cfg(windows)]
fn enable_utf8_console() {
    extern "system" {
        fn SetConsoleOutputCP(code_page_id: u32) -> i32;
        fn SetConsoleCP(code_page_id: u32) -> i32;
    }
    unsafe {
        SetConsoleOutputCP(65001);
        SetConsoleCP(65001);
    }
}

#[cfg(not(windows))]
fn enable_utf8_console() {}

fn print_running_warning() {
    let running = detect_running_targets();
    if !running.is_empty() {
        println!(
            "ВНИМАНИЕ: обнаружены запущенные процессы Antigravity ({}) — закройте их перед патчем/откатом (или добавьте --kill) либо перезапустите сразу после.",
            running.join(", ")
        );
    }
}

fn parse_u64_flag(args: &[String], flag: &str) -> Option<u64> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return args[i + 1].parse::<u64>().ok();
        }
        i += 1;
    }
    None
}

fn cmd_status(extra: &[PathBuf]) -> ExitCode {
    print_running_warning();
    let targets = inspect_all_targets(extra);

    println!("=== Клиентский гейт: патч ineligible -> inexigible ===");
    for t in targets.iter().filter(|t| t.kind == TargetKind::Binary) {
        println!("  {}", t.path.display());
        match &t.state {
            TargetState::Patched(d) => println!("      {d}  -> ПРОПАТЧЕН"),
            TargetState::Unpatched(d) => println!("      {d}  -> НЕ ПРОПАТЧЕН"),
            TargetState::Missing => println!("      нет файла"),
            TargetState::Error(e) => println!("      {e}"),
        }
    }

    println!("\n=== IDE: JS-обработчик отказа ===");
    for t in targets.iter().filter(|t| t.kind == TargetKind::Js) {
        println!("  {}", t.path.display());
        match &t.state {
            TargetState::Patched(_) => println!("      -> ПРОПАТЧЕН"),
            TargetState::Unpatched(_) => println!("      -> НЕ ПРОПАТЧЕН"),
            TargetState::Missing => println!("      нет файла"),
            TargetState::Error(e) => println!("      {e}"),
        }
    }

    println!("\n=== Сеть: DNS-подмена gate-хостов (системный резолвер) ===");
    for entry in check_dns_all() {
        let line = if entry.ips.is_empty() {
            "НЕ РАЗРЕШАЕТСЯ".into()
        } else {
            entry.ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        };
        println!("  {}\n      {line}", entry.host);
    }

    let auto = autostart_status();
    let mode = if auto.auto_kill { "авто-kill" } else { "бережный" };
    println!(
        "\nАвтопатчер: {} (режим: {})",
        if auto.enabled { &auto.detail } else { "выкл" },
        mode
    );
    println!("Папка данных: {}", data_dir().display());
    ExitCode::SUCCESS
}

fn cmd_kill() -> ExitCode {
    let report = stop_target_processes(Duration::from_millis(3500));
    println!("{}", report.message);
    if report.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

fn cmd_apply(skip_node: bool, kill_first: bool, extra: &[PathBuf]) -> ExitCode {
    if kill_first {
        let kr = stop_target_processes(Duration::from_millis(3500));
        println!("Процессы: {}", kr.message);
    } else {
        print_running_warning();
    }
    let mut all_ok = true;
    println!("=== Бинари ===");
    for p in find_bin_targets(extra) {
        let res = patch_binary(&p);
        println!("  {}: {}", p.display(), res.message);
        all_ok &= res.ok;
    }
    println!("\n=== IDE JS ===");
    for p in find_js_targets(extra) {
        let res = patch_js(&p, skip_node);
        println!("  {}: {}", p.display(), res.message);
        all_ok &= res.ok;
    }
    println!("\nБэкапы: {}", backup_dir().display());
    println!("Перезапустите Antigravity / Antigravity IDE.");
    if all_ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

fn cmd_revert(kill_first: bool, extra: &[PathBuf]) -> ExitCode {
    if kill_first {
        let kr = stop_target_processes(Duration::from_millis(3500));
        println!("Процессы: {}", kr.message);
    } else {
        print_running_warning();
    }
    let mut all_ok = true;
    for p in find_bin_targets(extra) {
        let res = revert_file(&p, "Antigravity / agy");
        println!("  {}: {}", p.display(), res.message);
        all_ok &= res.ok;
    }
    for p in find_js_targets(extra) {
        let res = revert_file(&p, "Antigravity IDE");
        println!("  {}: {}", p.display(), res.message);
        all_ok &= res.ok;
    }
    if all_ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

fn cmd_verify() -> ExitCode {
    let report = run_verify();

    println!("=== DNS-подмена + TLS ===");
    for h in &report.hosts {
        let Some(ip) = h.ip else {
            println!("  {}: НЕ РАЗРЕШАЕТСЯ", h.host);
            continue;
        };
        println!("  {}\n      {ip}", h.host);
        if let Some(cert) = &h.cert {
            println!("      сертификат: {cert}");
        }
        if let Some(w) = &h.warning {
            println!("      ВНИМАНИЕ: {w}");
        }
        if let Some(hint) = &h.hint {
            println!("      ПОДСКАЗКА: {hint}");
        }
    }

    println!("\n=== Внешний IP и геолокация Google ===");
    match &report.cf4 {
        Some(c) => println!("  IPv4 (Cloudflare): {}  loc={}  colo={}", c.ip, c.loc, c.colo),
        None => println!("  IPv4 (Cloudflare): недоступен"),
    }
    match &report.cf6 {
        Some(c) => println!("  IPv6 (Cloudflare): {}  loc={}  colo={}", c.ip, c.loc, c.colo),
        None => println!("  IPv6 (Cloudflare): нет / не используется"),
    }
    match &report.google_country {
        Some(c) => println!("  Геолокация Google: {c}"),
        None => println!("  Геолокация Google: не удалось определить"),
    }
    for w in &report.geo_warnings {
        println!("  ВНИМАНИЕ: {w}");
    }

    println!("\n=== Ответ сервера (401 = запрос дошёл до Google) ===");
    let h = "daily-cloudcode-pa.googleapis.com";
    if let Some(probe_res) = &report.probe_result {
        match probe_res {
            Ok(resp) => {
                let preview: String = resp.chars().take(220).collect();
                println!("  {h}: {preview}");
                if !report.probe_ok {
                    println!("      ВНИМАНИЕ: не 401");
                }
            }
            Err(e) => println!("  {h}: ошибка запроса: {e}"),
        }
    }
    println!(
        "\nИтог: {} (проверено за {:.2} с)",
        if report.ok { "ОК" } else { "есть проблемы" },
        report.elapsed.as_secs_f64()
    );
    if report.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

fn cmd_watch(args: &[String], extra: &[PathBuf]) -> ExitCode {
    let mut cfg = WatchConfig::load();
    let mut has_override = false;
    if args.iter().any(|a| a == "--kill") {
        cfg.auto_kill = true;
        has_override = true;
    }
    if args.iter().any(|a| a == "--no-node") {
        cfg.skip_node = true;
        has_override = true;
    }
    if let Some(secs) = parse_u64_flag(args, "--interval") {
        cfg.interval_secs = secs.clamp(3, 3600);
        has_override = true;
    }
    let once = args.iter().any(|a| a == "--once");

    if once {
        let report = run_watch_pass(&cfg, extra, Duration::ZERO);
        for m in &report.messages {
            println!("  {m}");
        }
        if report.messages.is_empty() {
            println!("Все найденные цели уже пропатчены.");
        }
        return if report.failed == 0 { ExitCode::SUCCESS } else { ExitCode::from(1) };
    }

    println!(
        "Автопатчер запущен (интервал: {} с, режим: {}, лог: {}). Нажмите Ctrl+C для остановки.",
        cfg.interval_secs,
        if cfg.auto_kill { "авто-kill" } else { "бережный" },
        watch_log_path().display()
    );
    let override_cfg = if has_override { Some(cfg) } else { None };
    match run_watch_loop(override_cfg, extra) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Ошибка автопатчера: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_autostart(args: &[String]) -> ExitCode {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let kill_opt = if args.iter().any(|a| a == "--kill") {
        Some(true)
    } else if args.iter().any(|a| a == "--no-kill") {
        Some(false)
    } else {
        None
    };
    let skip_node_opt = if args.iter().any(|a| a == "--no-node") {
        Some(true)
    } else {
        None
    };

    match sub {
        "on" | "enable" => {
            let res = autostart_enable(kill_opt, skip_node_opt);
            println!("{}", res.message);
            if res.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "off" | "disable" => {
            let res = autostart_disable();
            println!("{}", res.message);
            if res.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "status" => {
            let st = autostart_status();
            let mode = if st.auto_kill { "авто-kill" } else { "бережный" };
            println!("Автопатчер: {}", if st.enabled { "включён" } else { "выключен" });
            println!("Служба:     {}", st.detail);
            println!("Режим:      {mode}");
            println!("Конфиг:     {}", WatchConfig::path().display());
            println!("Лог:        {}", watch_log_path().display());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Использование: ag-unlocker autostart <on|off|status> [--kill|--no-kill] [--no-node]");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    enable_utf8_console();
    let args: Vec<String> = env::args().skip(1).collect();
    let extra = if args.len() > 1 { parse_extra_paths(&args[1..]) } else { Vec::new() };
    match args.first().map(String::as_str) {
        None => {
            if io::stdin().is_terminal() && io::stdout().is_terminal() {
                match tui::run() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("Ошибка TUI: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                cmd_status(&[])
            }
        }
        Some("status") => cmd_status(&extra),
        Some("kill") => cmd_kill(),
        Some("apply") => cmd_apply(
            args[1..].iter().any(|a| a == "--no-node"),
            args[1..].iter().any(|a| a == "--kill"),
            &extra,
        ),
        Some("revert") => cmd_revert(args[1..].iter().any(|a| a == "--kill"), &extra),
        Some("verify") => cmd_verify(),
        Some("watch") => cmd_watch(&args[1..], &extra),
        Some("autostart") => cmd_autostart(&args[1..]),
        Some("add-path") if args.len() >= 2 => {
            let res = save_custom_path(&args[1]);
            println!("{}", res.message);
            if res.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        _ => {
            eprintln!(
                "Использование: ag-unlocker [status | apply [--no-node] [--kill] | revert [--kill] | kill | verify | watch [--interval <с>] [--kill] [--once] | autostart <on|off|status> [--kill] | add-path <путь>] [--path <путь>]"
            );
            ExitCode::from(2)
        }
    }
}
