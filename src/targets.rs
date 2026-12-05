use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::backup::{home_dir, legacy_paths_file, paths_file};
use crate::patch::OpResult;

pub fn clean_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(trimmed)
}

pub fn shorten_home(p: &Path) -> String {
    let home = home_dir();
    if let Ok(rel) = p.strip_prefix(&home) {
        let s = rel.to_string_lossy();
        if s.is_empty() {
            return "~".into();
        }
        return format!("~/{s}");
    }
    p.display().to_string()
}

pub fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        let key = if cfg!(windows) {
            p.to_string_lossy().to_lowercase()
        } else {
            p.to_string_lossy().into_owned()
        };
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

fn read_paths_file(file: &Path) -> Vec<PathBuf> {
    let Ok(text) = fs::read_to_string(file) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(clean_path)
        .collect()
}

pub fn load_saved_paths_from(primary: &Path, legacy: Option<&Path>) -> Vec<PathBuf> {
    let mut out = read_paths_file(primary);
    if let Some(leg) = legacy {
        if leg != primary {
            out.extend(read_paths_file(leg));
        }
    }
    dedup_paths(out)
}

pub fn load_saved_paths() -> Vec<PathBuf> {
    let primary = paths_file();
    let legacy = legacy_paths_file();
    load_saved_paths_from(&primary, legacy.as_deref())
}

pub fn expand_custom_path(p: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut bins = Vec::new();
    let mut jss = Vec::new();
    if p.is_file() {
        let is_js = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("js"));
        if is_js {
            jss.push(p.to_path_buf());
        } else {
            bins.push(p.to_path_buf());
        }
        return (bins, jss);
    }
    if p.is_dir() {
        for sub in [
            p.join("resources").join("bin"),
            p.join("resources").join("app").join("extensions").join("antigravity").join("bin"),
            p.join("Contents").join("Resources").join("bin"),
            p.join("Contents")
                .join("Resources")
                .join("app")
                .join("extensions")
                .join("antigravity")
                .join("bin"),
            p.join("bin"),
            p.to_path_buf(),
        ] {
            if let Ok(entries) = fs::read_dir(&sub) {
                for entry in entries.flatten() {
                    let fp = entry.path();
                    if !fp.is_file() {
                        continue;
                    }
                    let Some(name) = fp.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let lower = name.to_lowercase();
                    let skip_ext = lower.ends_with(".json")
                        || lower.ends_with(".js")
                        || lower.ends_with(".txt")
                        || lower.ends_with(".tmp");
                    if skip_ext {
                        continue;
                    }
                    let is_target = if cfg!(windows) {
                        (lower.starts_with("language_server") && lower.ends_with(".exe"))
                            || lower == "agy.exe"
                    } else {
                        lower.starts_with("language_server") || lower == "agy"
                    };
                    if is_target {
                        bins.push(fp);
                    }
                }
            }
        }
        for main_js in [
            p.join("resources").join("app").join("out").join("main.js"),
            p.join("Contents").join("Resources").join("app").join("out").join("main.js"),
        ] {
            if main_js.is_file() {
                jss.push(main_js);
            }
        }
    }
    (bins, jss)
}

pub fn save_custom_path_in(raw: &str, file: &Path, legacy: Option<&Path>) -> OpResult {
    let p = clean_path(raw);
    if !p.exists() {
        return OpResult::err(format!("путь не найден: {}", p.display()));
    }
    let (bins, jss) = expand_custom_path(&p);
    let saved = load_saved_paths_from(file, legacy);
    let key = if cfg!(windows) {
        p.to_string_lossy().to_lowercase()
    } else {
        p.to_string_lossy().into_owned()
    };
    let exists = saved.iter().any(|x| {
        let xk = if cfg!(windows) {
            x.to_string_lossy().to_lowercase()
        } else {
            x.to_string_lossy().into_owned()
        };
        xk == key
    });
    if !exists {
        if let Some(parent) = file.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return OpResult::err(format!("ошибка создания папки данных: {e}"));
            }
        }
        match fs::OpenOptions::new().create(true).append(true).open(file) {
            Ok(mut f) => {
                if let Err(e) = writeln!(f, "{}", p.display()) {
                    return OpResult::err(format!("ошибка записи paths.txt: {e}"));
                }
            }
            Err(e) => return OpResult::err(format!("ошибка открытия paths.txt: {e}")),
        }
    }
    OpResult::ok(format!("добавлено: {} (найдено целей: {})", p.display(), bins.len() + jss.len()))
}

pub fn save_custom_path(raw: &str) -> OpResult {
    let primary = paths_file();
    let legacy = legacy_paths_file();
    save_custom_path_in(raw, &primary, legacy.as_deref())
}

pub fn parse_extra_paths(args: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--path" && i + 1 < args.len() {
            out.push(clean_path(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn find_agy_in_path() -> Vec<PathBuf> {
    let bin_name = if cfg!(windows) { "agy.exe" } else { "agy" };
    let mut out = Vec::new();
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let p = dir.join(bin_name);
            if p.is_file() {
                out.push(p);
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
pub fn find_bin_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let home = home_dir();
    let mut out = vec![
        PathBuf::from("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
        home.join("Applications/Antigravity.app/Contents/Resources/bin/language_server"),
        home.join(".gemini/bin/agy"),
        home.join(".local/bin/agy"),
        home.join("Library/Application Support/Antigravity/bin/agy"),
    ];
    for app_root in [
        PathBuf::from("/Applications/Antigravity IDE.app"),
        home.join("Applications/Antigravity IDE.app"),
    ] {
        let ext_bin = app_root
            .join("Contents")
            .join("Resources")
            .join("app")
            .join("extensions")
            .join("antigravity")
            .join("bin");
        if let Ok(entries) = fs::read_dir(&ext_bin) {
            for entry in entries.flatten() {
                let fp = entry.path();
                if fp.is_file() {
                    if let Some(name) = fp.file_name().and_then(|n| n.to_str()) {
                        if name.starts_with("language_server") {
                            out.push(fp);
                        }
                    }
                }
            }
        }
    }
    out.extend(find_agy_in_path());
    for cp in load_saved_paths().into_iter().chain(extra.iter().cloned()) {
        let (cb, _) = expand_custom_path(&cp);
        out.extend(cb);
    }
    dedup_paths(out)
}

#[cfg(target_os = "macos")]
pub fn find_js_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let home = home_dir();
    let mut out = vec![
        PathBuf::from("/Applications/Antigravity IDE.app/Contents/Resources/app/out/main.js"),
        home.join("Applications/Antigravity IDE.app/Contents/Resources/app/out/main.js"),
    ];
    for cp in load_saved_paths().into_iter().chain(extra.iter().cloned()) {
        let (_, cj) = expand_custom_path(&cp);
        out.extend(cj);
    }
    dedup_paths(out)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn find_bin_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let home = home_dir();
    let mut out = vec![
        PathBuf::from("/opt/antigravity-Linux/resources/bin/language_server"),
        home.join(".gemini/bin/agy"),
        home.join(".local/bin/agy"),
    ];
    out.extend(find_agy_in_path());
    for cp in load_saved_paths().into_iter().chain(extra.iter().cloned()) {
        let (cb, _) = expand_custom_path(&cp);
        out.extend(cb);
    }
    dedup_paths(out)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn find_js_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/opt/antigravity-ide-Linux/resources/app/out/main.js")];
    for cp in load_saved_paths().into_iter().chain(extra.iter().cloned()) {
        let (_, cj) = expand_custom_path(&cp);
        out.extend(cj);
    }
    dedup_paths(out)
}

#[cfg(windows)]
fn win_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "APPDATA"] {
        if let Some(val) = env::var_os(var) {
            let base = PathBuf::from(val);
            roots.push(base.join("Programs").join("Antigravity"));
            roots.push(base.join("Programs").join("Antigravity IDE"));
            roots.push(base.join("Antigravity"));
            roots.push(base.join("Antigravity IDE"));
        }
    }
    roots
}

#[cfg(windows)]
pub fn find_bin_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let home = home_dir();
    let mut cands = vec![
        home.join(".gemini").join("bin").join("agy.exe"),
        home.join(".local").join("bin").join("agy.exe"),
        home.join(".gemini").join("antigravity").join("bin").join("language_server.exe"),
        home.join(".gemini").join("antigravity").join("bin").join("language_server_windows_x64.exe"),
    ];
    for root in win_roots() {
        cands.push(root.join("agy.exe"));
        for sub in [
            root.join("resources").join("bin"),
            root.join("resources").join("app").join("extensions").join("antigravity").join("bin"),
        ] {
            if let Ok(entries) = fs::read_dir(&sub) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        let lower = name.to_lowercase();
                        if lower.starts_with("language_server") && lower.ends_with(".exe") {
                            cands.push(p);
                        }
                    }
                }
            } else {
                cands.push(sub.join("language_server_windows_x64.exe"));
            }
        }
    }
    cands.extend(find_agy_in_path());
    for cp in load_saved_paths().into_iter().chain(extra.iter().cloned()) {
        let (cb, _) = expand_custom_path(&cp);
        cands.extend(cb);
    }
    let unique = dedup_paths(cands);
    let existing: Vec<PathBuf> = unique.iter().filter(|p| p.is_file()).cloned().collect();
    if existing.is_empty() { unique.into_iter().take(4).collect() } else { existing }
}

#[cfg(windows)]
pub fn find_js_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut cands: Vec<PathBuf> = win_roots()
        .into_iter()
        .map(|r| r.join("resources").join("app").join("out").join("main.js"))
        .collect();
    for cp in load_saved_paths().into_iter().chain(extra.iter().cloned()) {
        let (_, cj) = expand_custom_path(&cp);
        cands.extend(cj);
    }
    let unique = dedup_paths(cands);
    let existing: Vec<PathBuf> = unique.iter().filter(|p| p.is_file()).cloned().collect();
    if existing.is_empty() { unique.into_iter().take(2).collect() } else { existing }
}

fn match_target_process_name(raw_name: &str) -> Option<String> {
    let base = raw_name.rsplit(['/', '\\']).next().unwrap_or(raw_name).trim();
    if base.is_empty() {
        return None;
    }
    let lower = base.to_lowercase();
    if lower.contains("ag-unlocker") || lower.contains("ag-unblock") {
        return None;
    }
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let matched = stem == "antigravity"
        || stem == "antigravity ide"
        || stem.starts_with("antigravity ")
        || stem.starts_with("language_server")
        || stem == "agy";
    if matched { Some(base.to_string()) } else { None }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningProc {
    pub pid: u32,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct KillReport {
    pub ok: bool,
    pub closed: usize,
    pub message: String,
}

#[cfg_attr(windows, allow(dead_code))]
pub fn parse_running_procs_unix(ps_output: &str, self_pid: u32) -> Vec<RunningProc> {
    let mut seen_pids = HashSet::new();
    let mut out = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_str, comm)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid || !seen_pids.insert(pid) {
            continue;
        }
        if let Some(name) = match_target_process_name(comm.trim()) {
            out.push(RunningProc { pid, name });
        }
    }
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_running_procs_windows(csv_output: &str, self_pid: u32) -> Vec<RunningProc> {
    let mut seen_pids = HashSet::new();
    let mut out = Vec::new();
    for line in csv_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(',');
        let image = parts.next().unwrap_or("").trim().trim_matches('"');
        let pid_str = parts.next().unwrap_or("").trim().trim_matches('"');
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid || !seen_pids.insert(pid) {
            continue;
        }
        if let Some(name) = match_target_process_name(image) {
            out.push(RunningProc { pid, name });
        }
    }
    out
}

#[cfg(not(windows))]
pub fn detect_running_procs() -> Vec<RunningProc> {
    let Ok(out) = Command::new("ps").args(["-eo", "pid=,comm="]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_running_procs_unix(&String::from_utf8_lossy(&out.stdout), std::process::id())
}

#[cfg(windows)]
pub fn detect_running_procs() -> Vec<RunningProc> {
    let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_running_procs_windows(&String::from_utf8_lossy(&out.stdout), std::process::id())
}

pub fn detect_running_targets() -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for proc in detect_running_procs() {
        if seen.insert(proc.name.to_lowercase()) {
            out.push(proc.name);
        }
    }
    out
}

#[cfg(not(windows))]
fn send_graceful_stop(procs: &[RunningProc]) {
    #[cfg(target_os = "macos")]
    {
        if procs.iter().any(|p| p.name.to_lowercase().starts_with("antigravity")) {
            let _ = Command::new("osascript")
                .args(["-e", "tell application \"Antigravity\" to quit"])
                .output();
            let _ = Command::new("osascript")
                .args(["-e", "tell application \"Antigravity IDE\" to quit"])
                .output();
        }
    }
    let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
    if !pids.is_empty() {
        let _ = Command::new("kill").arg("-TERM").args(&pids).output();
    }
}

#[cfg(not(windows))]
fn send_force_kill(procs: &[RunningProc]) {
    let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
    if !pids.is_empty() {
        let _ = Command::new("kill").arg("-9").args(&pids).output();
    }
}

#[cfg(windows)]
fn send_graceful_stop(procs: &[RunningProc]) {
    for p in procs {
        let _ = Command::new("taskkill").args(["/PID", &p.pid.to_string()]).output();
    }
}

#[cfg(windows)]
fn send_force_kill(procs: &[RunningProc]) {
    for p in procs {
        let _ = Command::new("taskkill").args(["/F", "/T", "/PID", &p.pid.to_string()]).output();
    }
}

fn wait_until_stopped(timeout: Duration) -> Vec<RunningProc> {
    let deadline = Instant::now() + timeout;
    loop {
        let alive = detect_running_procs();
        if alive.is_empty() || Instant::now() >= deadline {
            return alive;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// Мягко закрывает процессы Antigravity (`SIGTERM` / `quit` / `WM_CLOSE`),
/// а если они не завершились за `grace_timeout` — принудительно завершает (`SIGKILL` / `taskkill /F`).
pub fn stop_target_processes(grace_timeout: Duration) -> KillReport {
    let initial = detect_running_procs();
    if initial.is_empty() {
        return KillReport {
            ok: true,
            closed: 0,
            message: "запущенных процессов Antigravity не найдено".into(),
        };
    }
    let total = initial.len();

    send_graceful_stop(&initial);
    let mut alive = wait_until_stopped(grace_timeout);
    let mut used_force = false;

    if !alive.is_empty() {
        used_force = true;
        send_force_kill(&alive);
        alive = wait_until_stopped(Duration::from_millis(1500));
    }

    let closed = total.saturating_sub(alive.len());
    if alive.is_empty() {
        let msg = if used_force {
            format!("процессы закрыты (часть завершена принудительно, всего: {total})")
        } else {
            format!("процессы мягко закрыты (всего: {total})")
        };
        KillReport { ok: true, closed, message: msg }
    } else {
        let rem_names: Vec<String> = {
            let mut seen = HashSet::new();
            alive
                .into_iter()
                .filter(|p| seen.insert(p.name.to_lowercase()))
                .map(|p| p.name)
                .collect()
        };
        KillReport {
            ok: false,
            closed,
            message: format!(
                "не удалось закрыть часть процессов ({}) — возможно, нужны права администратора",
                rem_names.join(", ")
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = env::temp_dir().join(format!("ag-unlocker-targets-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_clean_path_dedup_and_parse_extra_paths() {
        assert_eq!(clean_path("  \"/tmp/a\"  "), PathBuf::from("/tmp/a"));
        assert_eq!(clean_path("'/tmp/b'"), PathBuf::from("/tmp/b"));
        assert_eq!(clean_path("~/foo"), home_dir().join("foo"));

        let deduped = dedup_paths(vec![
            PathBuf::from("/a/b"),
            PathBuf::from("/a/c"),
            PathBuf::from("/a/b"),
        ]);
        assert_eq!(deduped, vec![PathBuf::from("/a/b"), PathBuf::from("/a/c")]);

        let args = vec![
            "--no-node".into(),
            "--path".into(),
            "\"/opt/ag\"".into(),
            "--path".into(),
            "/opt/ide".into(),
        ];
        assert_eq!(
            parse_extra_paths(&args),
            vec![PathBuf::from("/opt/ag"), PathBuf::from("/opt/ide")]
        );
    }

    #[test]
    fn test_save_and_load_custom_paths_with_legacy_merge() {
        let tmp = TempDir::new("paths");
        let target_a = tmp.0.join("install_a");
        let target_b = tmp.0.join("install_b");
        fs::create_dir_all(&target_a).unwrap();
        fs::create_dir_all(&target_b).unwrap();

        let primary = tmp.0.join("nested/data/paths.txt");
        let legacy = tmp.0.join("legacy_paths.txt");
        fs::write(&legacy, format!("{}\n", target_a.display())).unwrap();

        let missing = save_custom_path_in("/definitely/nonexistent/path/xyz", &primary, Some(&legacy));
        assert!(!missing.ok);

        let added = save_custom_path_in(&target_b.to_string_lossy(), &primary, Some(&legacy));
        assert!(added.ok);
        assert!(primary.is_file());

        let loaded = load_saved_paths_from(&primary, Some(&legacy));
        assert_eq!(loaded, vec![target_b, target_a]);
    }

    #[test]
    fn test_expand_custom_path_finds_binary_and_main_js() {
        let tmp = TempDir::new("expand");
        let bin_dir = tmp.0.join("Contents/Resources/bin");
        let js_dir = tmp.0.join("Contents/Resources/app/out");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&js_dir).unwrap();

        let bin_name = if cfg!(windows) { "language_server.exe" } else { "language_server" };
        let bin_file = bin_dir.join(bin_name);
        let js_file = js_dir.join("main.js");
        fs::write(&bin_file, b"bin").unwrap();
        fs::write(&js_file, b"js").unwrap();
        fs::write(bin_dir.join("language_server.json"), b"{}").unwrap();

        let (bins, jss) = expand_custom_path(&tmp.0);
        assert_eq!(bins, vec![bin_file]);
        assert_eq!(jss, vec![js_file]);
    }

    #[test]
    fn test_parse_running_processes_unix_and_windows() {
        let ps_out = "\
    1 /sbin/launchd
  420 /Applications/Antigravity.app/Contents/MacOS/Antigravity
  421 /Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE
  422 /Applications/Antigravity.app/Contents/Resources/bin/language_server
  423 /Users/u/.local/bin/agy
  424 /usr/local/bin/ag-unlocker
  999 /Applications/Antigravity.app/Contents/Resources/bin/language_server_self
";
        let unix_found = parse_running_procs_unix(ps_out, 999);
        assert_eq!(
            unix_found,
            vec![
                RunningProc { pid: 420, name: "Antigravity".into() },
                RunningProc { pid: 421, name: "Antigravity IDE".into() },
                RunningProc { pid: 422, name: "language_server".into() },
                RunningProc { pid: 423, name: "agy".into() },
            ]
        );

        let tasklist_csv = "\
\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"
\"Antigravity.exe\",\"1234\",\"Console\",\"1\",\"120,000 K\"
\"language_server_windows_x64.exe\",\"2345\",\"Console\",\"1\",\"50,000 K\"
\"agy.exe\",\"3456\",\"Console\",\"1\",\"10,000 K\"
\"ag-unlocker.exe\",\"4567\",\"Console\",\"1\",\"5,000 K\"
\"Antigravity.exe\",\"5678\",\"Console\",\"1\",\"90,000 K\"
";
        let win_found = parse_running_procs_windows(tasklist_csv, 9999);
        assert_eq!(
            win_found,
            vec![
                RunningProc { pid: 1234, name: "Antigravity.exe".into() },
                RunningProc { pid: 2345, name: "language_server_windows_x64.exe".into() },
                RunningProc { pid: 3456, name: "agy.exe".into() },
                RunningProc { pid: 5678, name: "Antigravity.exe".into() },
            ]
        );
    }
}
