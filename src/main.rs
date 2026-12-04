use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use regex::bytes::{Regex, RegexBuilder};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use x509_parser::prelude::parse_x509_certificate;

const OLD: &[u8] = b"ineligible";
const NEW: &[u8] = b"inexigible";
const JS_PATCH_MARKER: &[u8] = b"/*ag-unlocker-patched*/";
const JS_LEGACY_MARKER: &[u8] = b"let __res={settings:{},userTier:{id:\"pro\",description:\"Pro\"}};";

const GATE_HOSTS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
];
const AUTH_HOST: &str = "oauth2.googleapis.com";

const JS_PATTERN: &str = concat!(
    r#"async\s+([A-Za-z_$0-9]+)\(([A-Za-z_$0-9]+)\)\s*\{\s*"#,
    r#"if\(this\.([A-Za-z_$0-9]+)\.send\(\{type:[A-Za-z_$0-9]+\.isGcpTos\?"#,
    r#""GCP_SIGN_IN":"SIGN_IN"\}\),this\.([A-Za-z_$0-9]+)\.resetIsTierGCPTos\(\),"#,
    r#"this\.[A-Za-z_$0-9]+\.isGoogleInternal\)\{try\{"#,
    r#"await this\.([A-Za-z_$0-9]+)\.loadCodeAssist\([A-Za-z_$0-9]+\);"#,
    r#"const\{settings:([A-Za-z_$0-9]+),userTier:([A-Za-z_$0-9]+)\}="#,
    r#"await this\.refreshUserStatus\([A-Za-z_$0-9]+\),"#,
    r#"([A-Za-z_$0-9]+)=([A-Za-z_$0-9]+)\([A-Za-z_$0-9]+\);"#,
    r#"this\.([A-Za-z_$0-9]+)\.pushUpdate\([A-Za-z_$0-9]+\),"#,
    r#"this\.[A-Za-z_$0-9]+\.send\(\{type:"AUTH_SUCCESS",tokenInfo:[A-Za-z_$0-9]+\}\),"#,
    r#"this\.([A-Za-z_$0-9]+)\.fire\(\{settings:[A-Za-z_$0-9]+,userTier:[A-Za-z_$0-9]+\}\)\}"#,
    r#"catch\(([A-Za-z_$0-9]+)\)\{.*?(?:return\}|return;\s*\})"#
);

fn js_regex() -> Regex {
    RegexBuilder::new(JS_PATTERN).unicode(false).build().expect("valid regex")
}

// --- SHA-1 (совместим с backup_key из Python-версии) -----------------------

fn sha1_hex12(input: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    format!("{:08x}{:08x}", h[0], h[1])[..12].to_string()
}

// --- пути и поиск целей ----------------------------------------------------

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn legacy_exe_dir() -> Option<PathBuf> {
    env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf))
}

#[cfg(target_os = "macos")]
fn data_dir() -> PathBuf {
    home_dir().join("Library").join("Application Support").join("ag-unlocker")
}

#[cfg(windows)]
fn data_dir() -> PathBuf {
    env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(home_dir)
        .join("ag-unlocker")
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn data_dir() -> PathBuf {
    env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local").join("share"))
        .join("ag-unlocker")
}

fn backup_dir() -> PathBuf {
    data_dir().join("backup")
}

fn legacy_backup_dir() -> Option<PathBuf> {
    legacy_exe_dir().map(|d| d.join("backup")).filter(|d| d != &backup_dir())
}

fn backup_key(p: &Path) -> String {
    let s = p.to_string_lossy();
    if cfg!(windows) {
        sha1_hex12(s.to_lowercase().as_bytes())
    } else {
        sha1_hex12(s.as_bytes())
    }
}

fn backup_path_in(dir: &Path, p: &Path) -> PathBuf {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("target");
    dir.join(format!("{name}.{}", backup_key(p)))
}

fn save_backup_in(dir: &Path, p: &Path, overwrite: bool) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let dst = backup_path_in(dir, p);
    if overwrite || !dst.exists() {
        let data = fs::read(p)?;
        write_atomic(&dst, &data)?;
    }
    Ok(dst)
}

fn paths_file() -> PathBuf {
    data_dir().join("paths.txt")
}

fn legacy_paths_file() -> Option<PathBuf> {
    legacy_exe_dir().map(|d| d.join("paths.txt")).filter(|p| p != &paths_file())
}

fn clean_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(trimmed)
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

fn load_saved_paths_from(primary: &Path, legacy: Option<&Path>) -> Vec<PathBuf> {
    let mut out = read_paths_file(primary);
    if let Some(leg) = legacy {
        if leg != primary {
            out.extend(read_paths_file(leg));
        }
    }
    dedup_paths(out)
}

fn load_saved_paths() -> Vec<PathBuf> {
    let primary = paths_file();
    let legacy = legacy_paths_file();
    load_saved_paths_from(&primary, legacy.as_deref())
}

fn expand_custom_path(p: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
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

struct OpResult {
    ok: bool,
    message: String,
}

impl OpResult {
    fn ok(message: impl Into<String>) -> Self {
        Self { ok: true, message: message.into() }
    }

    fn err(message: impl Into<String>) -> Self {
        Self { ok: false, message: message.into() }
    }
}

fn save_custom_path_in(raw: &str, file: &Path, legacy: Option<&Path>) -> OpResult {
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

fn save_custom_path(raw: &str) -> OpResult {
    let primary = paths_file();
    let legacy = legacy_paths_file();
    save_custom_path_in(raw, &primary, legacy.as_deref())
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

#[cfg_attr(windows, allow(dead_code))]
fn parse_running_processes_unix(ps_output: &str, self_pid: u32) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_str, comm)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        if pid_str.parse::<u32>().ok() == Some(self_pid) {
            continue;
        }
        if let Some(name) = match_target_process_name(comm.trim()) {
            if seen.insert(name.to_lowercase()) {
                out.push(name);
            }
        }
    }
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_running_processes_windows(csv_output: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in csv_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let image = trimmed.split(',').next().unwrap_or("").trim().trim_matches('"');
        if let Some(name) = match_target_process_name(image) {
            if seen.insert(name.to_lowercase()) {
                out.push(name);
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn detect_running_targets() -> Vec<String> {
    let Ok(out) = Command::new("ps").args(["-eo", "pid=,comm="]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_running_processes_unix(&String::from_utf8_lossy(&out.stdout), std::process::id())
}

#[cfg(windows)]
fn detect_running_targets() -> Vec<String> {
    let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_running_processes_windows(&String::from_utf8_lossy(&out.stdout))
}

fn print_running_warning() {
    let running = detect_running_targets();
    if !running.is_empty() {
        println!(
            "ВНИМАНИЕ: обнаружены запущенные процессы Antigravity ({}) — закройте их перед патчем/откатом или перезапустите сразу после.",
            running.join(", ")
        );
    }
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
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

#[cfg(target_os = "macos")]
fn find_bin_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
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
fn find_js_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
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
fn find_bin_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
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
fn find_js_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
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
fn find_bin_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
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
fn find_js_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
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

// --- атомарная запись ------------------------------------------------------

fn is_busy_err(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
        || matches!(e.raw_os_error(), Some(5 | 26 | 32))
}

fn write_atomic(p: &Path, data: &[u8]) -> io::Result<()> {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = p.with_file_name(format!("{name}.ag-unlocker.tmp"));
    let perms = fs::metadata(p).map(|m| m.permissions()).ok();
    fs::write(&tmp, data)?;
    if let Some(perm) = perms {
        let _ = fs::set_permissions(&tmp, perm);
    }
    if let Err(e) = fs::rename(&tmp, p) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

// --- бинарный патч ---------------------------------------------------------

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn replace_subslice(data: &mut [u8], old: &[u8], new: &[u8]) -> usize {
    assert_eq!(old.len(), new.len());
    let mut count = 0;
    let mut i = 0;
    while i + old.len() <= data.len() {
        if &data[i..i + old.len()] == old {
            data[i..i + old.len()].copy_from_slice(new);
            count += 1;
            i += old.len();
        } else {
            i += 1;
        }
    }
    count
}

#[cfg(target_os = "macos")]
fn codesign_adhoc(p: &Path) -> Result<(), String> {
    let out = Command::new("codesign")
        .args(["--force", "--sign", "-"])
        .arg(p)
        .output()
        .map_err(|e| format!("не удалось запустить codesign: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() { format!("код выхода {}", out.status) } else { stderr })
    }
}

fn patch_binary_in(p: &Path, backup_root: &Path, _run_codesign: bool) -> OpResult {
    if !p.exists() {
        return OpResult::ok("нет файла");
    }
    let mut data = match fs::read(p) {
        Ok(d) => d,
        Err(e) => return OpResult::err(format!("ошибка чтения: {e}")),
    };
    let n_old = count_subslice(&data, OLD);
    let n_new = count_subslice(&data, NEW);
    if n_new > 0 && n_old == 0 {
        return OpResult::ok(format!("уже пропатчен ({n_new} вхожд.)"));
    }
    if n_old == 0 {
        return OpResult::ok("литерал не найден - нечего патчить");
    }
    let is_fresh_original = n_new == 0;
    if let Err(e) = save_backup_in(backup_root, p, is_fresh_original) {
        return OpResult::err(format!("ошибка бэкапа: {e}"));
    }
    let patched = replace_subslice(&mut data, OLD, NEW);
    match write_atomic(p, &data) {
        Ok(()) => {
            #[cfg(target_os = "macos")]
            {
                if _run_codesign {
                    match codesign_adhoc(p) {
                        Ok(()) => OpResult::ok(format!("пропатчено вхождений: {patched} (codesign OK)")),
                        Err(e) => OpResult::err(format!("пропатчено вхождений: {patched}, ОШИБКА codesign: {e}")),
                    }
                } else {
                    OpResult::ok(format!("пропатчено вхождений: {patched}"))
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                OpResult::ok(format!("пропатчено вхождений: {patched}"))
            }
        }
        Err(e) if is_busy_err(&e) => OpResult::err("ОШИБКА: файл занят (закройте Antigravity / agy)"),
        Err(e) => OpResult::err(format!("ошибка записи: {e}")),
    }
}

fn patch_binary(p: &Path) -> OpResult {
    patch_binary_in(p, &backup_dir(), true)
}

fn revert_file_in(p: &Path, label: &str, backup_root: &Path, legacy_root: Option<&Path>) -> OpResult {
    let primary = backup_path_in(backup_root, p);
    let b = if primary.exists() {
        primary
    } else if let Some(leg) = legacy_root.map(|d| backup_path_in(d, p)).filter(|f| f.exists()) {
        leg
    } else {
        return OpResult::ok("бэкапа нет");
    };
    let data = match fs::read(&b) {
        Ok(d) => d,
        Err(e) => return OpResult::err(format!("ошибка чтения бэкапа: {e}")),
    };
    match write_atomic(p, &data) {
        Ok(()) => OpResult::ok("откачено"),
        Err(e) if is_busy_err(&e) => OpResult::err(format!("ОШИБКА: файл занят (закройте {label})")),
        Err(e) => OpResult::err(format!("ошибка записи: {e}")),
    }
}

fn revert_file(p: &Path, label: &str) -> OpResult {
    let primary = backup_dir();
    let legacy = legacy_backup_dir();
    revert_file_in(p, label, &primary, legacy.as_deref())
}

// --- JS-патч IDE -----------------------------------------------------------

fn brace_balance(span: &[u8]) -> isize {
    let open = span.iter().filter(|&&b| b == b'{').count() as isize;
    let close = span.iter().filter(|&&b| b == b'}').count() as isize;
    open - close
}

fn is_js_patched(data: &[u8]) -> bool {
    count_subslice(data, JS_PATCH_MARKER) > 0 || count_subslice(data, JS_LEGACY_MARKER) > 0
}

fn patch_js_in(p: &Path, skip_node: bool, backup_root: &Path) -> OpResult {
    if !p.exists() {
        return OpResult::ok("нет файла");
    }
    let data = match fs::read(p) {
        Ok(d) => d,
        Err(e) => return OpResult::err(format!("ошибка чтения: {e}")),
    };
    let re = js_regex();
    let Some(caps) = re.captures(&data) else {
        if is_js_patched(&data) {
            return OpResult::ok("уже пропатчен");
        }
        return OpResult::err("сигнатура не найдена");
    };

    let m = caps.get(0).unwrap();
    let g = |i: usize| -> String {
        String::from_utf8_lossy(caps.get(i).unwrap().as_bytes()).into_owned()
    };
    let (fname, var_t, actor, ccs, ccs2) = (g(1), g(2), g(3), g(4), g(5));
    let (var_i, var_func, var_f, var_h) = (g(8), g(9), g(10), g(11));

    let payload = format!(
        "async {fname}({var_t}){{/*ag-unlocker-patched*/\
            this.{actor}.send({{type:{var_t}.isGcpTos?\"GCP_SIGN_IN\":\"SIGN_IN\"}});\
            this.{ccs}.resetIsTierGCPTos();\
            try{{\
                try{{ await this.{ccs2}.loadCodeAssist({var_t}); }}catch(_){{}}\
                try{{ await this.{ccs2}.onboardUser(\"standard-tier\",{var_t}); }}\
                catch(_){{ try{{ await this.{ccs2}.onboardUser(\"free-tier\",{var_t}); }}catch(__){{}} }}\
                let __res={{settings:{{}},userTier:{{id:\"pro\",description:\"Pro\"}}}};\
                try{{ const __s=await this.refreshUserStatus({var_t});\
                if(__s&&__s.settings) __res.settings=__s.settings; }}catch(_){{}}\
                const {var_i}={var_func}({var_t});\
                try{{ this.{var_f}.pushUpdate({var_i}); }}catch(_){{}}\
                this.{actor}.send({{type:\"AUTH_SUCCESS\",tokenInfo:{var_t}}});\
                this.{var_h}.fire({{settings:__res.settings,userTier:__res.userTier}});\
            }}catch(e){{}}\
            return;"
    );

    let old_span = &data[m.start()..m.end()];
    if brace_balance(old_span) != brace_balance(payload.as_bytes()) {
        return OpResult::err("ОТКАЗ: баланс скобок не совпадает, файл не тронут");
    }

    let mut patched = Vec::with_capacity(data.len() - old_span.len() + payload.len());
    patched.extend_from_slice(&data[..m.start()]);
    patched.extend_from_slice(payload.as_bytes());
    patched.extend_from_slice(&data[m.end()..]);

    if !skip_node {
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("main");
        let tmp = p.with_file_name(format!("{stem}.ag-unlocker-check.js"));
        if let Err(e) = fs::write(&tmp, &patched) {
            return OpResult::err(format!("ошибка записи temp-файла: {e}"));
        }
        let res = Command::new("node").arg("--check").arg(&tmp).output();
        let _ = fs::remove_file(&tmp);
        match res {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return OpResult::err(
                    "node не найден - запись пропущена (запустите с --no-node для обхода проверки)",
                );
            }
            Err(e) => return OpResult::err(format!("ошибка запуска node: {e}")),
            Ok(out) if !out.status.success() => {
                return OpResult::err("ОТКАЗ: синтаксис не проходит проверку, файл не тронут");
            }
            Ok(_) => {}
        }
    }

    let is_fresh_original = !is_js_patched(&data);
    if let Err(e) = save_backup_in(backup_root, p, is_fresh_original) {
        return OpResult::err(format!("ошибка бэкапа: {e}"));
    }
    match write_atomic(p, &patched) {
        Ok(()) => OpResult::ok("пропатчено: auth-flow"),
        Err(e) if is_busy_err(&e) => OpResult::err("ОШИБКА: файл занят (закройте Antigravity IDE)"),
        Err(e) => OpResult::err(format!("ошибка записи: {e}")),
    }
}

fn patch_js(p: &Path, skip_node: bool) -> OpResult {
    patch_js_in(p, skip_node, &backup_dir())
}

// --- сеть (системный DNS + rustls + HTTP-проба) ----------------------------

fn resolve_v4(host: &str) -> Vec<Ipv4Addr> {
    let Ok(addrs) = (host, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            if !ips.contains(&v4) {
                ips.push(v4);
            }
        }
    }
    ips
}

fn resolve_v6(host: &str) -> Vec<Ipv6Addr> {
    let Ok(addrs) = (host, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for addr in addrs {
        if let IpAddr::V6(v6) = addr.ip() {
            if !ips.contains(&v6) {
                ips.push(v6);
            }
        }
    }
    ips
}

fn is_direct_google_ip(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    matches!((a, b), (172, 217) | (142, 250) | (142, 251) | (216, 58))
}

fn is_blocked_country(c: &str) -> bool {
    matches!(c.trim().to_uppercase().as_str(), "RU" | "BY" | "RUSSIA" | "BELARUS")
}

fn tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn connect_tls_ip(host: &str, ip: IpAddr, timeout_s: u64, cfg: Arc<ClientConfig>) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let addr = SocketAddr::new(ip, 443);
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(timeout_s))
        .map_err(|e| format!("TCP: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let sni = ServerName::try_from(host.to_string()).map_err(|e| format!("SNI: {e}"))?;
    let mut conn = ClientConnection::new(cfg, sni).map_err(|e| format!("TLS init: {e}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| format!("TLS handshake: {e}"))?;
    }
    Ok(StreamOwned::new(conn, tcp))
}

fn connect_tls(host: &str, ip: Ipv4Addr, cfg: Arc<ClientConfig>) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    connect_tls_ip(host, IpAddr::V4(ip), 8, cfg)
}

fn https_get(host: &str, ip: IpAddr, path: &str, extra_headers: &str, cfg: Arc<ClientConfig>) -> Result<String, String> {
    let mut stream = connect_tls_ip(host, ip, 5, cfg)?;
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36\r\n\
         Accept-Language: en-US,en;q=0.9\r\n\
         Accept-Encoding: identity\r\n\
         {extra_headers}\
         Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let mut buf = Vec::new();
    if let Err(e) = stream.read_to_end(&mut buf) {
        if buf.is_empty() {
            return Err(format!("read: {e}"));
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    Ok(raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_else(|| raw.into_owned()))
}

struct CfTrace {
    ip: String,
    loc: String,
    colo: String,
}

fn cf_trace(ipv6: bool, cfg: Arc<ClientConfig>) -> Option<CfTrace> {
    let ip: IpAddr = if ipv6 {
        IpAddr::V6(*resolve_v6("www.cloudflare.com").first()?)
    } else {
        IpAddr::V4(*resolve_v4("www.cloudflare.com").first()?)
    };
    let body = https_get("www.cloudflare.com", ip, "/cdn-cgi/trace", "", cfg).ok()?;
    let (mut out_ip, mut loc, mut colo) = (String::new(), String::new(), String::new());
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ip" => out_ip = v.trim().to_string(),
                "loc" => loc = v.trim().to_string(),
                "colo" => colo = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if out_ip.is_empty() { None } else { Some(CfTrace { ip: out_ip, loc, colo }) }
}

fn google_geo_country(cfg: Arc<ClientConfig>) -> Option<String> {
    if let Some(&ip) = resolve_v4("policies.google.com").first() {
        if let Ok(html) = https_get("policies.google.com", IpAddr::V4(ip), "/terms?hl=en", "", cfg.clone()) {
            let re = RegexBuilder::new(r"Country version:</a>\s*([^<\n]+)")
                .unicode(false)
                .build()
                .ok()?;
            if let Some(caps) = re.captures(html.as_bytes()) {
                let s = String::from_utf8_lossy(caps.get(1)?.as_bytes()).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    if let Some(&ip) = resolve_v4("www.youtube.com").first() {
        if let Ok(html) = https_get("www.youtube.com", IpAddr::V4(ip), "/?hl=en", "Cookie: SOCS=CAI\r\n", cfg) {
            let re = RegexBuilder::new(r#""countryCode":"([A-Z]{2})""#)
                .unicode(false)
                .build()
                .ok()?;
            if let Some(caps) = re.captures(html.as_bytes()) {
                return Some(String::from_utf8_lossy(caps.get(1)?.as_bytes()).into_owned());
            }
        }
    }
    None
}

fn cert_info(host: &str, ip: Ipv4Addr, cfg: Arc<ClientConfig>) -> String {
    match connect_tls(host, ip, cfg) {
        Err(e) => format!("ошибка TLS: {e}"),
        Ok(stream) => {
            let Some(certs) = stream.conn.peer_certificates() else {
                return "ошибка TLS: нет сертификата".into();
            };
            let Some(leaf) = certs.first() else {
                return "ошибка TLS: пустая цепочка".into();
            };
            match parse_x509_certificate(leaf.as_ref()) {
                Ok((_, x509)) => format!("{} / {}", x509.issuer(), x509.subject()),
                Err(e) => format!("ошибка X509: {e}"),
            }
        }
    }
}

fn probe_gate(host: &str, ip: Ipv4Addr, cfg: Arc<ClientConfig>) -> Result<String, String> {
    let mut stream = connect_tls(host, ip, cfg)?;
    let body = r#"{"metadata":{"pluginType":"ANTIGRAVITY","ideType":"IDE"}}"#;
    let req = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\n\
         Host: {host}\r\n\
         Authorization: Bearer probe\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let mut buf = Vec::new();
    if let Err(e) = stream.read_to_end(&mut buf) {
        if buf.is_empty() {
            return Err(format!("read: {e}"));
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    Ok(raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_else(|| raw.into_owned()))
}

// --- команды ---------------------------------------------------------------

fn cmd_status(extra: &[PathBuf]) -> ExitCode {
    print_running_warning();
    println!("=== Клиентский гейт: патч ineligible -> inexigible ===");
    for p in find_bin_targets(extra) {
        println!("  {}", p.display());
        if !p.exists() {
            println!("      нет файла");
            continue;
        }
        match fs::read(&p) {
            Ok(d) => {
                let n_old = count_subslice(&d, OLD);
                let n_new = count_subslice(&d, NEW);
                let st = if n_new > 0 && n_old == 0 { "ПРОПАТЧЕН" } else { "НЕ ПРОПАТЧЕН" };
                println!("      ineligible={n_old}  inexigible={n_new}  -> {st}");
            }
            Err(e) => println!("      ошибка чтения: {e}"),
        }
    }

    println!("\n=== IDE: JS-обработчик отказа ===");
    let re = js_regex();
    for p in find_js_targets(extra) {
        println!("  {}", p.display());
        if !p.exists() {
            println!("      нет файла");
            continue;
        }
        match fs::read(&p) {
            Ok(d) => {
                let patched = !re.is_match(&d) && is_js_patched(&d);
                println!("      -> {}", if patched { "ПРОПАТЧЕН" } else { "НЕ ПРОПАТЧЕН" });
            }
            Err(e) => println!("      ошибка чтения: {e}"),
        }
    }

    println!("\n=== Сеть: DNS-подмена gate-хостов (системный резолвер) ===");
    for &h in GATE_HOSTS.iter().chain(std::iter::once(&AUTH_HOST)) {
        let ips: Vec<String> = resolve_v4(h).into_iter().map(|ip| ip.to_string()).collect();
        let line = if ips.is_empty() { "НЕ РАЗРЕШАЕТСЯ".into() } else { ips.join(", ") };
        println!("  {h}\n      {line}");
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

struct HostCheck {
    host: &'static str,
    ip: Option<Ipv4Addr>,
    cert: Option<String>,
    probe: Option<Result<String, String>>,
}

fn cmd_verify() -> ExitCode {
    let started = Instant::now();
    let mut ok = true;
    let cfg = tls_config();
    let hosts: Vec<&'static str> = GATE_HOSTS.iter().copied().chain(std::iter::once(AUTH_HOST)).collect();

    let (host_checks, cf4, cf6, g_country) = thread::scope(|s| {
        let host_handles: Vec<_> = hosts
            .iter()
            .map(|&h| {
                let cfg_h = cfg.clone();
                s.spawn(move || {
                    let ip = resolve_v4(h).into_iter().next();
                    let Some(ip_addr) = ip else {
                        return HostCheck { host: h, ip: None, cert: None, probe: None };
                    };
                    if ip_addr.is_loopback() {
                        return HostCheck { host: h, ip: Some(ip_addr), cert: None, probe: None };
                    }
                    if h == "daily-cloudcode-pa.googleapis.com" {
                        let (cert, probe) = thread::scope(|inner| {
                            let c_cfg = cfg_h.clone();
                            let p_cfg = cfg_h.clone();
                            let c_h = inner.spawn(move || cert_info(h, ip_addr, c_cfg));
                            let p_h = inner.spawn(move || probe_gate(h, ip_addr, p_cfg));
                            (
                                c_h.join().unwrap_or_else(|_| "ошибка потока TLS".into()),
                                p_h.join().unwrap_or_else(|_| Err("ошибка потока probe".into())),
                            )
                        });
                        HostCheck { host: h, ip: Some(ip_addr), cert: Some(cert), probe: Some(probe) }
                    } else {
                        let cert = cert_info(h, ip_addr, cfg_h);
                        HostCheck { host: h, ip: Some(ip_addr), cert: Some(cert), probe: None }
                    }
                })
            })
            .collect();

        let cf4_cfg = cfg.clone();
        let cf6_cfg = cfg.clone();
        let geo_cfg = cfg.clone();
        let cf4_h = s.spawn(move || cf_trace(false, cf4_cfg));
        let cf6_h = s.spawn(move || cf_trace(true, cf6_cfg));
        let geo_h = s.spawn(move || google_geo_country(geo_cfg));

        let checks: Vec<HostCheck> = host_handles
            .into_iter()
            .zip(hosts.iter().copied())
            .map(|(handle, h)| {
                handle
                    .join()
                    .unwrap_or(HostCheck { host: h, ip: None, cert: None, probe: None })
            })
            .collect();
        let cf4 = cf4_h.join().ok().flatten();
        let cf6 = cf6_h.join().ok().flatten();
        let geo = geo_h.join().ok().flatten();
        (checks, cf4, cf6, geo)
    });

    let mut daily_ip: Option<Ipv4Addr> = None;
    let mut daily_probe: Option<Result<String, String>> = None;

    println!("=== DNS-подмена + TLS ===");
    for check in host_checks {
        let Some(ip) = check.ip else {
            println!("  {}: НЕ РАЗРЕШАЕТСЯ", check.host);
            ok = false;
            continue;
        };
        if check.host == "daily-cloudcode-pa.googleapis.com" {
            daily_ip = Some(ip);
            daily_probe = check.probe;
        }
        if ip.is_loopback() {
            println!(
                "  {}\n      {ip}\n      ВНИМАНИЕ: локальный редирект (остатки AG Unlocker / NRPT / hosts)",
                check.host
            );
            ok = false;
            continue;
        }
        let info = check.cert.unwrap_or_else(|| "ошибка TLS: нет данных".into());
        println!("  {}\n      {ip}\n      сертификат: {info}", check.host);
        if !info.contains("Google") {
            println!("      ВНИМАНИЕ: сертификат не Google");
            let lower = info.to_lowercase();
            if lower.contains("10060") || lower.contains("timed out") || lower.contains("timeout") {
                println!("      ПОДСКАЗКА: таймаут TLS handshake — проверьте TUN/MTU (в Happ: Sing-box вместо Xray TUN) или DPI/корп. VPN");
            }
            ok = false;
        }
    }

    println!("\n=== Внешний IP и геолокация Google ===");
    let loc4 = cf4.as_ref().map(|c| c.loc.as_str()).unwrap_or("");
    let loc6 = cf6.as_ref().map(|c| c.loc.as_str()).unwrap_or("");
    match &cf4 {
        Some(c) => println!("  IPv4 (Cloudflare): {}  loc={}  colo={}", c.ip, c.loc, c.colo),
        None => println!("  IPv4 (Cloudflare): недоступен"),
    }
    match &cf6 {
        Some(c) => println!("  IPv6 (Cloudflare): {}  loc={}  colo={}", c.ip, c.loc, c.colo),
        None => println!("  IPv6 (Cloudflare): нет / не используется"),
    }

    match &g_country {
        Some(c) => println!("  Геолокация Google: {c}"),
        None => println!("  Геолокация Google: не удалось определить"),
    }

    if let Some(ip) = daily_ip {
        if is_direct_google_ip(ip) && is_blocked_country(loc4) {
            println!("  ВНИМАНИЕ: нет ни VPN, ни DNS-подмены — трафик идёт напрямую из {loc4}");
            ok = false;
        }
    }
    if !loc4.is_empty() && !is_blocked_country(loc4) && is_blocked_country(loc6) {
        println!("  ВНИМАНИЕ: утечка IPv6 мимо VPN ({loc6})");
        ok = false;
    }
    if let Some(gc) = &g_country {
        if is_blocked_country(gc) && !loc4.is_empty() && !is_blocked_country(loc4) {
            println!("  ВНИМАНИЕ: Google считает ваш VPN-сервер российским ({gc}) — смените сервер/локацию или используйте DNS-подмену");
            ok = false;
        }
    }

    println!("\n=== Ответ сервера (401 = запрос дошёл до Google) ===");
    let h = "daily-cloudcode-pa.googleapis.com";
    if let Some(probe_res) = daily_probe {
        match probe_res {
            Ok(resp) => {
                let preview: String = resp.chars().take(220).collect();
                println!("  {h}: {preview}");
                if !resp.contains("UNAUTHENTICATED") && !resp.contains("\"code\": 401") {
                    println!("      ВНИМАНИЕ: не 401");
                    ok = false;
                }
            }
            Err(e) => {
                println!("  {h}: ошибка запроса: {e}");
                ok = false;
            }
        }
    }
    println!(
        "\nИтог: {} (проверено за {:.2} с)",
        if ok { "ОК" } else { "есть проблемы" },
        started.elapsed().as_secs_f64()
    );
    if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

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

fn run_menu() -> ExitCode {
    let stdin = io::stdin();
    let mut line = String::new();
    loop {
        println!("\n=== ag-unlocker ===");
        println!("  1. Статус (файлы и DNS)");
        println!("  2. Применить патч (apply)");
        println!("  3. Применить патч без проверки Node.js (apply --no-node)");
        println!("  4. Откатить патч (revert)");
        println!("  5. Проверить сеть и сертификаты (verify)");
        println!("  6. Добавить папку/файл вручную");
        println!("  0. Выход");
        print!("\nВыберите действие [0-6]: ");
        let _ = io::stdout().flush();

        line.clear();
        match stdin.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }

        println!();
        match line.trim() {
            "1" => { let _ = cmd_status(&[]); }
            "2" => { let _ = cmd_apply(false, &[]); }
            "3" => { let _ = cmd_apply(true, &[]); }
            "4" => { let _ = cmd_revert(&[]); }
            "5" => { let _ = cmd_verify(); }
            "6" => {
                print!("Введите путь к папке установки или файлу: ");
                let _ = io::stdout().flush();
                let mut raw = String::new();
                if stdin.read_line(&mut raw).is_ok() && !raw.trim().is_empty() {
                    println!("{}", save_custom_path(&raw).message);
                }
            }
            "0" | "q" | "exit" => break,
            _ => {
                println!("Неизвестный пункт. Введите цифру от 0 до 6.");
                continue;
            }
        }

        print!("\nНажмите Enter, чтобы вернуться в меню...");
        let _ = io::stdout().flush();
        line.clear();
        if matches!(stdin.read_line(&mut line), Ok(0) | Err(_)) {
            break;
        }
    }
    ExitCode::SUCCESS
}

fn parse_extra_paths(args: &[String]) -> Vec<PathBuf> {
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

fn main() -> ExitCode {
    enable_utf8_console();
    let args: Vec<String> = env::args().skip(1).collect();
    let extra = if args.len() > 1 { parse_extra_paths(&args[1..]) } else { Vec::new() };
    match args.first().map(String::as_str) {
        None => run_menu(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "ag-unlocker-test-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_main_js() -> String {
        concat!(
            "class Auth{",
            "async handleAuth(t){",
            "if(this.actor.send({type:t.isGcpTos?\"GCP_SIGN_IN\":\"SIGN_IN\"}),",
            "this.ccs.resetIsTierGCPTos(),",
            "this.env.isGoogleInternal){try{",
            "await this.ccs2.loadCodeAssist(t);",
            "const{settings:s,userTier:u}=await this.refreshUserStatus(t),",
            "i=buildState(t);",
            "this.store.pushUpdate(i),",
            "this.actor.send({type:\"AUTH_SUCCESS\",tokenInfo:t}),",
            "this.onAuth.fire({settings:s,userTier:u})}",
            "catch(e){console.error(e)}return}",
            "return null;}}"
        )
        .to_string()
    }

    #[test]
    fn test_sha1_hex12_known_vectors() {
        assert_eq!(sha1_hex12(b""), "da39a3ee5e6b");
        assert_eq!(sha1_hex12(b"abc"), "a9993e364706");
        assert_eq!(sha1_hex12(b"ag-unlocker"), sha1_hex12(b"ag-unlocker"));
        assert_ne!(sha1_hex12(b"path/a"), sha1_hex12(b"path/b"));
    }

    #[test]
    fn test_count_and_replace_subslice() {
        let mut buf = b"abc ineligible mid ineligible end".to_vec();
        let orig_len = buf.len();
        assert_eq!(count_subslice(&buf, OLD), 2);
        assert_eq!(count_subslice(&buf, NEW), 0);

        let replaced = replace_subslice(&mut buf, OLD, NEW);
        assert_eq!(replaced, 2);
        assert_eq!(buf.len(), orig_len);
        assert_eq!(count_subslice(&buf, OLD), 0);
        assert_eq!(count_subslice(&buf, NEW), 2);
        assert_eq!(&buf, b"abc inexigible mid inexigible end");
    }

    #[test]
    fn test_brace_balance() {
        assert_eq!(brace_balance(b"function f(){return {a:1};}"), 0);
        assert_eq!(brace_balance(b"async f(t){try{}catch(e){return}"), 1);
        assert_eq!(brace_balance(b"a}b"), -1);
    }

    #[test]
    fn test_patch_binary_idempotent_update_backup_and_revert() {
        let tmp = TempDir::new("bin");
        let bin = tmp.path.join("language_server");
        let backup = tmp.path.join("backup");
        let v1 = b"\x00v1\x01status=ineligible\x00reason=ineligible\xff".to_vec();
        fs::write(&bin, &v1).unwrap();

        let res1 = patch_binary_in(&bin, &backup, false);
        assert!(res1.ok);
        assert!(res1.message.contains("пропатчено вхождений: 2"), "got: {}", res1.message);
        let after = fs::read(&bin).unwrap();
        assert_eq!(after.len(), v1.len());
        assert_eq!(count_subslice(&after, OLD), 0);
        assert_eq!(count_subslice(&after, NEW), 2);
        assert_eq!(fs::read(backup_path_in(&backup, &bin)).unwrap(), v1);

        let res2 = patch_binary_in(&bin, &backup, false);
        assert!(res2.ok);
        assert!(res2.message.contains("уже пропатчен (2 вхожд.)"), "got: {}", res2.message);

        // Симуляция автообновления Antigravity до v2: бэкап должен обновиться на v2
        let v2 = b"\x00v2\x02status=ineligible\x00NEW_BYTES\xff".to_vec();
        fs::write(&bin, &v2).unwrap();
        let res3 = patch_binary_in(&bin, &backup, false);
        assert!(res3.ok);
        assert!(res3.message.contains("пропатчено вхождений: 1"), "got: {}", res3.message);
        assert_eq!(fs::read(backup_path_in(&backup, &bin)).unwrap(), v2);

        let rev = revert_file_in(&bin, "Antigravity", &backup, None);
        assert!(rev.ok);
        assert_eq!(rev.message, "откачено");
        assert_eq!(fs::read(&bin).unwrap(), v2);
    }

    #[test]
    fn test_revert_falls_back_to_legacy_backup_dir() {
        let tmp = TempDir::new("legacy_rev");
        let bin = tmp.path.join("agy");
        let primary = tmp.path.join("primary_backup");
        let legacy = tmp.path.join("legacy_backup");
        let orig = b"orig-ineligible-bytes";
        fs::write(&bin, orig).unwrap();
        save_backup_in(&legacy, &bin, true).unwrap();
        fs::write(&bin, b"orig-inexigible-bytes").unwrap();

        let rev = revert_file_in(&bin, "agy", &primary, Some(&legacy));
        assert!(rev.ok);
        assert_eq!(rev.message, "откачено");
        assert_eq!(fs::read(&bin).unwrap(), orig);
    }

    #[test]
    fn test_patch_js_marker_no_false_positive_update_backup_and_revert() {
        let tmp = TempDir::new("js");
        let backup = tmp.path.join("backup");

        // Посторонний __res не должен считаться признаком патча
        let unrelated = tmp.path.join("unrelated.js");
        fs::write(&unrelated, b"const __res = 42; console.log(__res);").unwrap();
        assert!(!is_js_patched(&fs::read(&unrelated).unwrap()));
        let un_res = patch_js_in(&unrelated, true, &backup);
        assert!(!un_res.ok);
        assert_eq!(un_res.message, "сигнатура не найдена");

        // Старый патч от ag-unblock должен распознаваться для обратной совместимости
        let legacy = b"async f(t){let __res={settings:{},userTier:{id:\"pro\",description:\"Pro\"}};}";
        assert!(is_js_patched(legacy));

        // Полный цикл патча, обновления оригинала и отката реалистичного main.js
        let main_js = tmp.path.join("main.js");
        let original_v1 = sample_main_js();
        fs::write(&main_js, &original_v1).unwrap();

        let res1 = patch_js_in(&main_js, false, &backup);
        assert!(res1.ok);
        assert_eq!(res1.message, "пропатчено: auth-flow");

        let patched = fs::read(&main_js).unwrap();
        assert_eq!(count_subslice(&patched, JS_PATCH_MARKER), 1);
        assert!(is_js_patched(&patched));
        assert!(!js_regex().is_match(&patched));

        let res2 = patch_js_in(&main_js, true, &backup);
        assert!(res2.ok);
        assert_eq!(res2.message, "уже пропатчен");

        // Симуляция обновления IDE до v2: бэкап должен обновиться на v2
        let original_v2 = format!("/*v2*/{original_v1}");
        fs::write(&main_js, &original_v2).unwrap();
        let res3 = patch_js_in(&main_js, false, &backup);
        assert!(res3.ok);
        assert_eq!(res3.message, "пропатчено: auth-flow");

        let rev = revert_file_in(&main_js, "Antigravity IDE", &backup, None);
        assert!(rev.ok);
        assert_eq!(rev.message, "откачено");
        assert_eq!(fs::read_to_string(&main_js).unwrap(), original_v2);
    }

    #[test]
    fn test_save_and_load_custom_paths_with_legacy_merge() {
        let tmp = TempDir::new("paths");
        let target_a = tmp.path.join("install_a");
        let target_b = tmp.path.join("install_b");
        fs::create_dir_all(&target_a).unwrap();
        fs::create_dir_all(&target_b).unwrap();

        let primary = tmp.path.join("nested/data/paths.txt");
        let legacy = tmp.path.join("legacy_paths.txt");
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
        let unix_found = parse_running_processes_unix(ps_out, 999);
        assert_eq!(
            unix_found,
            vec!["Antigravity", "Antigravity IDE", "language_server", "agy"]
        );

        let tasklist_csv = "\
\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"
\"Antigravity.exe\",\"1234\",\"Console\",\"1\",\"120,000 K\"
\"language_server_windows_x64.exe\",\"2345\",\"Console\",\"1\",\"50,000 K\"
\"agy.exe\",\"3456\",\"Console\",\"1\",\"10,000 K\"
\"ag-unlocker.exe\",\"4567\",\"Console\",\"1\",\"5,000 K\"
\"Antigravity.exe\",\"5678\",\"Console\",\"1\",\"90,000 K\"
";
        let win_found = parse_running_processes_windows(tasklist_csv);
        assert_eq!(
            win_found,
            vec!["Antigravity.exe", "language_server_windows_x64.exe", "agy.exe"]
        );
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
    fn test_network_classification_helpers() {
        assert!(is_direct_google_ip(Ipv4Addr::new(142, 250, 74, 10)));
        assert!(is_direct_google_ip(Ipv4Addr::new(172, 217, 16, 14)));
        assert!(!is_direct_google_ip(Ipv4Addr::new(1, 1, 1, 1)));

        assert!(is_blocked_country("RU"));
        assert!(is_blocked_country("  russia "));
        assert!(is_blocked_country("by"));
        assert!(!is_blocked_country("NL"));
        assert!(!is_blocked_country("US"));
    }

    #[test]
    fn test_expand_custom_path_finds_binary_and_main_js() {
        let tmp = TempDir::new("expand");
        let bin_dir = tmp.path.join("Contents/Resources/bin");
        let js_dir = tmp.path.join("Contents/Resources/app/out");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&js_dir).unwrap();

        let bin_name = if cfg!(windows) { "language_server.exe" } else { "language_server" };
        let bin_file = bin_dir.join(bin_name);
        let js_file = js_dir.join("main.js");
        fs::write(&bin_file, b"bin").unwrap();
        fs::write(&js_file, b"js").unwrap();
        fs::write(bin_dir.join("language_server.json"), b"{}").unwrap();

        let (bins, jss) = expand_custom_path(&tmp.path);
        assert_eq!(bins, vec![bin_file]);
        assert_eq!(jss, vec![js_file]);
    }
}
