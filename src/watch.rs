use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::backup::{data_dir, write_atomic};
use crate::patch::{
    inspect_all_targets, patch_binary, patch_js, OpResult, TargetKind, TargetState,
};
use crate::targets::{detect_running_targets, stop_target_processes};

const DEFAULT_INTERVAL_SECS: u64 = 15;
const DEBOUNCE_SECS: u64 = 5;
const MAX_STABILIZE_WAIT_SECS: u64 = 60;
const MAX_LOG_BYTES: u64 = 256 * 1024;

#[cfg(target_os = "macos")]
const LAUNCHD_LABEL: &str = "ru.akonyaev.ag-unlocker";

#[cfg(windows)]
const WIN_TASK_NAME: &str = "AG-Unlocker-Watch";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchConfig {
    pub auto_kill: bool,
    pub skip_node: bool,
    pub interval_secs: u64,
    pub notify: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            auto_kill: false,
            skip_node: false,
            interval_secs: DEFAULT_INTERVAL_SECS,
            notify: true,
        }
    }
}

impl WatchConfig {
    pub fn path() -> PathBuf {
        data_dir().join("watch.conf")
    }

    pub fn load() -> Self {
        Self::load_from(&Self::path())
    }

    pub fn load_from(path: &Path) -> Self {
        let mut cfg = Self::default();
        let Ok(text) = fs::read_to_string(path) else {
            return cfg;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let val = v.trim();
            match k.trim() {
                "auto_kill" => cfg.auto_kill = matches!(val, "1" | "true" | "yes" | "on"),
                "skip_node" => cfg.skip_node = matches!(val, "1" | "true" | "yes" | "on"),
                "notify" => cfg.notify = !matches!(val, "0" | "false" | "no" | "off"),
                "interval_secs" => {
                    if let Ok(n) = val.parse::<u64>() {
                        cfg.interval_secs = n.clamp(3, 3600);
                    }
                }
                _ => {}
            }
        }
        cfg
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_to(&Self::path())
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = format!(
            "# Конфигурация фонового автопатчера ag-unlocker\nauto_kill={}\nskip_node={}\ninterval_secs={}\nnotify={}\n",
            self.auto_kill,
            self.skip_node,
            self.interval_secs.clamp(3, 3600),
            self.notify,
        );
        write_atomic(path, body.as_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub auto_kill: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(FileStamp { len: meta.len(), modified: meta.modified().ok() })
}

pub fn watch_log_path() -> PathBuf {
    data_dir().join("watch.log")
}

fn append_watch_log(msg: &str) {
    let path = watch_log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = fs::write(&path, b"");
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn send_desktop_notification(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display notification \"{}\" with title \"{}\"",
            esc(body),
            esc(title)
        );
        let _ = Command::new("osascript").args(["-e", &script]).output();
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = Command::new("notify-send").args([title, body]).output();
    }
    #[cfg(windows)]
    {
        let esc = |s: &str| s.replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $n = New-Object System.Windows.Forms.NotifyIcon; \
             $n.Icon = [System.Drawing.SystemIcons]::Information; \
             $n.Visible = $true; \
             $n.ShowBalloonTip(5000, '{}', '{}', [System.Windows.Forms.ToolTipIcon]::Info); \
             Start-Sleep -Seconds 6; $n.Dispose()",
            esc(title),
            esc(body)
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .output();
    }
}

/// Ждёт, пока размеры и mtime всех указанных файлов перестанут меняться в течение `debounce`
/// (защита от патча файла в середине распаковки обновления).
fn wait_files_stable(paths: &[PathBuf], debounce: Duration, max_wait: Duration) {
    if paths.is_empty() || debounce.is_zero() {
        return;
    }
    let start = SystemTime::now();
    let mut stable_since = SystemTime::now();
    let mut last: HashMap<&PathBuf, Option<FileStamp>> =
        paths.iter().map(|p| (p, file_stamp(p))).collect();

    loop {
        thread::sleep(Duration::from_secs(1));
        let mut changed = false;
        for p in paths {
            let cur = file_stamp(p);
            if last.get(p) != Some(&cur) {
                last.insert(p, cur);
                changed = true;
            }
        }
        if changed {
            stable_since = SystemTime::now();
        }
        let stable_elapsed = stable_since.elapsed().unwrap_or_default();
        let total_elapsed = start.elapsed().unwrap_or_default();
        if stable_elapsed >= debounce || total_elapsed >= max_wait {
            break;
        }
    }
}

#[derive(Clone, Debug)]
pub struct WatchPassReport {
    pub patched: usize,
    pub failed: usize,
    pub waiting_for_close: usize,
    pub messages: Vec<String>,
}

/// Выполняет один цикл проверки и автопатча всех не пропатченных целей.
pub fn run_watch_pass(
    cfg: &WatchConfig,
    extra: &[PathBuf],
    debounce: Duration,
) -> WatchPassReport {
    let targets = inspect_all_targets(extra);
    let unpatched: Vec<_> = targets
        .into_iter()
        .filter(|t| matches!(t.state, TargetState::Unpatched(_)))
        .collect();

    if unpatched.is_empty() {
        return WatchPassReport {
            patched: 0,
            failed: 0,
            waiting_for_close: 0,
            messages: Vec::new(),
        };
    }

    let paths: Vec<PathBuf> = unpatched.iter().map(|t| t.path.clone()).collect();
    wait_files_stable(&paths, debounce, Duration::from_secs(MAX_STABILIZE_WAIT_SECS));

    let mut messages = Vec::new();
    let running = detect_running_targets();
    let mut closed_processes = false;

    if !running.is_empty() && cfg.auto_kill {
        let kr = stop_target_processes(Duration::from_millis(3500));
        messages.push(format!("автозакрытие процессов: {}", kr.message));
        closed_processes = kr.ok && kr.closed > 0;
    }

    let mut patched = 0usize;
    let mut failed = 0usize;
    let mut waiting_for_close = 0usize;

    for target in &unpatched {
        let res = match target.kind {
            TargetKind::Binary => patch_binary(&target.path),
            TargetKind::Js => patch_js(&target.path, cfg.skip_node),
        };
        let name = target
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("target");
        if res.ok {
            if !res.message.contains("уже пропатчен") {
                patched += 1;
            }
            messages.push(format!("{name}: {}", res.message));
        } else if res.message.contains("файл занят") {
            waiting_for_close += 1;
            messages.push(format!("{name}: ждёт закрытия Antigravity ({})", res.message));
        } else {
            failed += 1;
            messages.push(format!("{name}: ошибка — {}", res.message));
        }
    }

    for m in &messages {
        append_watch_log(m);
    }

    if patched > 0 && cfg.notify {
        let still_running = !detect_running_targets().is_empty();
        let note = if still_running {
            format!(
                "Пропатчено целей после обновления: {patched}. Перезапустите Antigravity для применения."
            )
        } else if closed_processes {
            format!("Antigravity закрыт и пропатчен после обновления (целей: {patched}). Можно запускать.")
        } else {
            format!("Обновление Antigravity автоматически пропатчено (целей: {patched}).")
        };
        send_desktop_notification("AG-Unlocker", &note);
    }

    WatchPassReport { patched, failed, waiting_for_close, messages }
}

/// Бесконечный фоновый цикл автопатчера (перечитывает `watch.conf` на каждом шаге).
pub fn run_watch_loop(initial_override: Option<WatchConfig>, extra: &[PathBuf]) -> io::Result<()> {
    append_watch_log("автопатчер запущен");
    let mut last_waiting_logged = false;

    loop {
        let cfg = initial_override.clone().unwrap_or_else(WatchConfig::load);
        let report = run_watch_pass(&cfg, extra, Duration::from_secs(DEBOUNCE_SECS));

        if report.patched > 0 {
            println!("Автопатч: обновлено целей — {}", report.patched);
            last_waiting_logged = false;
        } else if report.waiting_for_close > 0 && !last_waiting_logged {
            println!("Автопатч: файл заблокирован процессом, ждём закрытия Antigravity…");
            last_waiting_logged = true;
        } else if report.waiting_for_close == 0 {
            last_waiting_logged = false;
        }

        thread::sleep(Duration::from_secs(cfg.interval_secs.clamp(3, 3600)));
    }
}

// ---------------------------------------------------------------------------
// Регистрация автозапуска в ОС (macOS LaunchAgent / Linux systemd / Windows Task Scheduler)
// ---------------------------------------------------------------------------

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_launchd_plist(exe: &Path, log_path: &Path) -> String {
    let esc = |p: &Path| {
        p.display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>ru.akonyaev.ag-unlocker</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>watch</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        exe = esc(exe),
        log = esc(log_path),
    )
}

#[cfg_attr(not(all(not(windows), not(target_os = "macos"))), allow(dead_code))]
pub fn build_systemd_unit(exe: &Path) -> String {
    format!(
        "[Unit]\nDescription=AG-Unlocker auto-patcher\nAfter=default.target\n\n\
         [Service]\nType=simple\nExecStart=\"{}\" watch\nRestart=on-failure\nRestartSec=10\n\n\
         [Install]\nWantedBy=default.target\n",
        exe.display()
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_vbs(exe: &Path) -> String {
    let escaped = exe.display().to_string().replace('"', "\"\"");
    format!("CreateObject(\"WScript.Shell\").Run \"\"\"{escaped}\"\" watch\", 0, False\r\n")
}

#[cfg(target_os = "macos")]
fn launchd_plist_path() -> PathBuf {
    crate::backup::home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

#[cfg(target_os = "macos")]
fn macos_uid() -> String {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".into())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn systemd_unit_path() -> PathBuf {
    env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::backup::home_dir().join(".config"))
        .join("systemd")
        .join("user")
        .join("ag-unlocker.service")
}

#[cfg(windows)]
fn windows_vbs_path() -> PathBuf {
    data_dir().join("watch.vbs")
}

pub fn autostart_status() -> AutostartStatus {
    let cfg = WatchConfig::load();
    #[cfg(target_os = "macos")]
    {
        let plist = launchd_plist_path();
        let enabled = plist.is_file();
        AutostartStatus {
            enabled,
            auto_kill: cfg.auto_kill,
            detail: if enabled {
                format!("LaunchAgent ({})", plist.display())
            } else {
                "отключён".into()
            },
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let unit = systemd_unit_path();
        let enabled = unit.is_file();
        AutostartStatus {
            enabled,
            auto_kill: cfg.auto_kill,
            detail: if enabled {
                format!("systemd --user ({})", unit.display())
            } else {
                "отключён".into()
            },
        }
    }
    #[cfg(windows)]
    {
        let enabled = Command::new("schtasks")
            .args(["/Query", "/TN", WIN_TASK_NAME])
            .output()
            .is_ok_and(|o| o.status.success());
        AutostartStatus {
            enabled,
            auto_kill: cfg.auto_kill,
            detail: if enabled {
                format!("Планировщик задач ({WIN_TASK_NAME})")
            } else {
                "отключён".into()
            },
        }
    }
}

pub fn autostart_enable(auto_kill: Option<bool>, skip_node: Option<bool>) -> OpResult {
    let mut cfg = WatchConfig::load();
    if let Some(k) = auto_kill {
        cfg.auto_kill = k;
    }
    if let Some(s) = skip_node {
        cfg.skip_node = s;
    }
    if let Err(e) = cfg.save() {
        return OpResult::err(format!("не удалось сохранить watch.conf: {e}"));
    }

    let Ok(exe) = env::current_exe().and_then(fs::canonicalize) else {
        return OpResult::err("не удалось определить путь к исполняемому файлу ag-unlocker");
    };

    #[cfg(target_os = "macos")]
    {
        let plist = launchd_plist_path();
        if let Some(parent) = plist.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return OpResult::err(format!("ошибка создания LaunchAgents: {e}"));
            }
        }
        let xml = build_launchd_plist(&exe, &watch_log_path());
        if let Err(e) = write_atomic(&plist, xml.as_bytes()) {
            return OpResult::err(format!("ошибка записи plist: {e}"));
        }
        let domain = format!("gui/{}", macos_uid());
        let plist_s = plist.to_string_lossy().into_owned();
        let _ = Command::new("launchctl").args(["bootout", &domain, &plist_s]).output();
        let boot = Command::new("launchctl").args(["bootstrap", &domain, &plist_s]).output();
        let ok = match boot {
            Ok(o) if o.status.success() => true,
            _ => Command::new("launchctl")
                .args(["load", "-w", &plist_s])
                .output()
                .is_ok_and(|o| o.status.success()),
        };
        if !ok {
            return OpResult::err(format!(
                "plist создан ({}), но launchctl не смог активировать службу",
                plist.display()
            ));
        }
        let mode = if cfg.auto_kill { "авто-kill" } else { "бережный" };
        OpResult::ok(format!("автопатчер включён (LaunchAgent, режим: {mode})"))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let unit = systemd_unit_path();
        if let Some(parent) = unit.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return OpResult::err(format!("ошибка создания systemd/user: {e}"));
            }
        }
        if let Err(e) = write_atomic(&unit, build_systemd_unit(&exe).as_bytes()) {
            return OpResult::err(format!("ошибка записи systemd unit: {e}"));
        }
        let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
        let out = Command::new("systemctl")
            .args(["--user", "enable", "--now", "ag-unlocker.service"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let mode = if cfg.auto_kill { "авто-kill" } else { "бережный" };
                OpResult::ok(format!("автопатчер включён (systemd --user, режим: {mode})"))
            }
            _ => OpResult::err(format!(
                "unit записан ({}), но systemctl --user вернул ошибку",
                unit.display()
            )),
        }
    }

    #[cfg(windows)]
    {
        let vbs = windows_vbs_path();
        if let Some(parent) = vbs.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return OpResult::err(format!("ошибка создания папки данных: {e}"));
            }
        }
        if let Err(e) = write_atomic(&vbs, build_windows_vbs(&exe).as_bytes()) {
            return OpResult::err(format!("ошибка записи watch.vbs: {e}"));
        }
        let tr = format!("wscript.exe //B \"{}\"", vbs.display());
        let out = Command::new("schtasks")
            .args(["/Create", "/F", "/SC", "ONLOGON", "/TN", WIN_TASK_NAME, "/TR", &tr])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let _ = Command::new("schtasks").args(["/Run", "/TN", WIN_TASK_NAME]).output();
                let mode = if cfg.auto_kill { "авто-kill" } else { "бережный" };
                OpResult::ok(format!("автопатчер включён (Планировщик задач, режим: {mode})"))
            }
            Ok(o) => OpResult::err(format!(
                "ошибка schtasks: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => OpResult::err(format!("ошибка запуска schtasks: {e}")),
        }
    }
}

pub fn autostart_disable() -> OpResult {
    #[cfg(target_os = "macos")]
    {
        let plist = launchd_plist_path();
        let plist_s = plist.to_string_lossy().into_owned();
        let domain = format!("gui/{}", macos_uid());
        let _ = Command::new("launchctl").args(["bootout", &domain, &plist_s]).output();
        let _ = Command::new("launchctl").args(["unload", "-w", &plist_s]).output();
        if plist.exists() {
            if let Err(e) = fs::remove_file(&plist) {
                return OpResult::err(format!("не удалось удалить plist: {e}"));
            }
        }
        OpResult::ok("автопатчер отключён (LaunchAgent удалён)")
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let unit = systemd_unit_path();
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "ag-unlocker.service"])
            .output();
        if unit.exists() {
            if let Err(e) = fs::remove_file(&unit) {
                return OpResult::err(format!("не удалось удалить unit: {e}"));
            }
        }
        let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
        OpResult::ok("автопатчер отключён (systemd unit удалён)")
    }

    #[cfg(windows)]
    {
        let _ = Command::new("schtasks").args(["/End", "/TN", WIN_TASK_NAME]).output();
        let _ = Command::new("schtasks").args(["/Delete", "/F", "/TN", WIN_TASK_NAME]).output();
        let vbs = windows_vbs_path();
        if vbs.exists() {
            let _ = fs::remove_file(&vbs);
        }
        OpResult::ok("автопатчер отключён (задача Планировщика удалена)")
    }
}

pub fn toggle_auto_kill() -> OpResult {
    let mut cfg = WatchConfig::load();
    cfg.auto_kill = !cfg.auto_kill;
    match cfg.save() {
        Ok(()) => {
            if cfg.auto_kill {
                OpResult::ok("режим автопатчера: авто-kill (закрывать Antigravity при обновлении)")
            } else {
                OpResult::ok("режим автопатчера: бережный (не закрывать Antigravity автоматически)")
            }
        }
        Err(e) => OpResult::err(format!("ошибка сохранения watch.conf: {e}")),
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
            let p = env::temp_dir().join(format!("ag-unlocker-watch-{label}-{}-{n}", std::process::id()));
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
    fn test_watch_config_roundtrip_and_clamping() {
        let tmp = TempDir::new("cfg");
        let path = tmp.0.join("watch.conf");

        assert_eq!(WatchConfig::load_from(&path), WatchConfig::default());

        let cfg = WatchConfig {
            auto_kill: true,
            skip_node: true,
            interval_secs: 1, // должно ограничиться до 3
            notify: false,
        };
        cfg.save_to(&path).unwrap();

        let loaded = WatchConfig::load_from(&path);
        assert!(loaded.auto_kill);
        assert!(loaded.skip_node);
        assert_eq!(loaded.interval_secs, 3);
        assert!(!loaded.notify);
    }

    #[test]
    fn test_service_file_generators() {
        let exe = Path::new("/usr/local/bin/ag-unlocker");
        let log = Path::new("/Users/test/Library/Application Support/ag-unlocker/watch.log");

        let plist = build_launchd_plist(exe, log);
        assert!(plist.contains("ru.akonyaev.ag-unlocker"));
        assert!(plist.contains("<string>/usr/local/bin/ag-unlocker</string>"));
        assert!(plist.contains("<string>watch</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));

        let unit = build_systemd_unit(exe);
        assert!(unit.contains("ExecStart=\"/usr/local/bin/ag-unlocker\" watch"));
        assert!(unit.contains("Restart=on-failure"));

        let vbs = build_windows_vbs(Path::new("C:\\Tools\\ag-unlocker.exe"));
        assert!(vbs.contains("WScript.Shell"));
        assert!(vbs.contains("ag-unlocker.exe"));
        assert!(vbs.contains("watch"));
    }
}
