mod backup;
mod banner;
mod net;
mod patch;
mod targets;
mod tui;

use std::env;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::backup::{backup_dir, data_dir};
use crate::net::{check_dns_all, run_verify};
use crate::patch::{
    inspect_all_targets, patch_binary, patch_js, revert_file, TargetKind, TargetState,
};
use crate::targets::{
    detect_running_targets, find_bin_targets, find_js_targets, parse_extra_paths, save_custom_path,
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
            "ВНИМАНИЕ: обнаружены запущенные процессы Antigravity ({}) — закройте их перед патчем/откатом или перезапустите сразу после.",
            running.join(", ")
        );
    }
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
    println!("\nПапка данных: {}", data_dir().display());
    ExitCode::SUCCESS
}

fn cmd_apply(skip_node: bool, extra: &[PathBuf]) -> ExitCode {
    print_running_warning();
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

fn cmd_revert(extra: &[PathBuf]) -> ExitCode {
    print_running_warning();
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
        Some("apply") => cmd_apply(args[1..].iter().any(|a| a == "--no-node"), &extra),
        Some("revert") => cmd_revert(&extra),
        Some("verify") => cmd_verify(),
        Some("add-path") if args.len() >= 2 => {
            let res = save_custom_path(&args[1]);
            println!("{}", res.message);
            if res.ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        _ => {
            eprintln!("Использование: ag-unlocker [status | apply [--no-node] | revert | verify | add-path <путь>] [--path <путь>]");
            ExitCode::from(2)
        }
    }
}
