use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::bytes::{Regex, RegexBuilder};

use crate::backup::{
    backup_dir, backup_path_in, is_busy_err, legacy_backup_dir, save_backup_in, write_atomic,
};
use crate::targets::{find_bin_targets, find_js_targets};

pub const OLD: &[u8] = b"ineligible";
pub const NEW: &[u8] = b"inexigible";
pub const JS_PATCH_MARKER: &[u8] = b"/*ag-unlocker-patched*/";
pub const JS_LEGACY_MARKER: &[u8] =
    b"let __res={settings:{},userTier:{id:\"pro\",description:\"Pro\"}};";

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

pub struct OpResult {
    pub ok: bool,
    pub message: String,
}

impl OpResult {
    pub fn ok(message: impl Into<String>) -> Self {
        Self { ok: true, message: message.into() }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self { ok: false, message: message.into() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    Binary,
    Js,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetState {
    Patched(String),
    Unpatched(String),
    Missing,
    Error(String),
}

#[derive(Clone, Debug)]
pub struct TargetStatus {
    pub kind: TargetKind,
    pub path: PathBuf,
    pub state: TargetState,
}

pub fn js_regex() -> Regex {
    RegexBuilder::new(JS_PATTERN).unicode(false).build().expect("valid regex")
}

pub fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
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

pub fn replace_subslice(data: &mut [u8], old: &[u8], new: &[u8]) -> usize {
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

pub fn brace_balance(span: &[u8]) -> isize {
    let open = span.iter().filter(|&&b| b == b'{').count() as isize;
    let close = span.iter().filter(|&&b| b == b'}').count() as isize;
    open - close
}

pub fn is_js_patched(data: &[u8]) -> bool {
    count_subslice(data, JS_PATCH_MARKER) > 0 || count_subslice(data, JS_LEGACY_MARKER) > 0
}

pub fn inspect_bin_target(p: &Path) -> TargetStatus {
    if !p.exists() {
        return TargetStatus { kind: TargetKind::Binary, path: p.to_path_buf(), state: TargetState::Missing };
    }
    let state = match fs::read(p) {
        Ok(d) => {
            let n_old = count_subslice(&d, OLD);
            let n_new = count_subslice(&d, NEW);
            let detail = format!("ineligible={n_old}  inexigible={n_new}");
            if n_new > 0 && n_old == 0 {
                TargetState::Patched(detail)
            } else {
                TargetState::Unpatched(detail)
            }
        }
        Err(e) => TargetState::Error(format!("ошибка чтения: {e}")),
    };
    TargetStatus { kind: TargetKind::Binary, path: p.to_path_buf(), state }
}

pub fn inspect_js_target(p: &Path, re: &Regex) -> TargetStatus {
    if !p.exists() {
        return TargetStatus { kind: TargetKind::Js, path: p.to_path_buf(), state: TargetState::Missing };
    }
    let state = match fs::read(p) {
        Ok(d) => {
            if !re.is_match(&d) && is_js_patched(&d) {
                TargetState::Patched("auth-flow".into())
            } else {
                TargetState::Unpatched("оригинал".into())
            }
        }
        Err(e) => TargetState::Error(format!("ошибка чтения: {e}")),
    };
    TargetStatus { kind: TargetKind::Js, path: p.to_path_buf(), state }
}

pub fn inspect_all_targets(extra: &[PathBuf]) -> Vec<TargetStatus> {
    let re = js_regex();
    let mut out: Vec<TargetStatus> =
        find_bin_targets(extra).iter().map(|p| inspect_bin_target(p)).collect();
    out.extend(find_js_targets(extra).iter().map(|p| inspect_js_target(p, &re)));
    out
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

pub fn patch_binary_in(p: &Path, backup_root: &Path, _run_codesign: bool) -> OpResult {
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
        return OpResult::ok("литерал не найден — нечего патчить");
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

pub fn patch_binary(p: &Path) -> OpResult {
    patch_binary_in(p, &backup_dir(), true)
}

pub fn revert_file_in(
    p: &Path,
    label: &str,
    backup_root: &Path,
    legacy_root: Option<&Path>,
) -> OpResult {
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

pub fn revert_file(p: &Path, label: &str) -> OpResult {
    let primary = backup_dir();
    let legacy = legacy_backup_dir();
    revert_file_in(p, label, &primary, legacy.as_deref())
}

pub fn patch_js_in(p: &Path, skip_node: bool, backup_root: &Path) -> OpResult {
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
                    "node не найден — запись пропущена (используйте --no-node для обхода проверки)",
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

pub fn patch_js(p: &Path, skip_node: bool) -> OpResult {
    patch_js_in(p, skip_node, &backup_dir())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = env::temp_dir().join(format!("ag-unlocker-patch-{label}-{}-{n}", std::process::id()));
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
        let bin = tmp.0.join("language_server");
        let backup = tmp.0.join("backup");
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
        let bin = tmp.0.join("agy");
        let primary = tmp.0.join("primary_backup");
        let legacy = tmp.0.join("legacy_backup");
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
        let backup = tmp.0.join("backup");

        let unrelated = tmp.0.join("unrelated.js");
        fs::write(&unrelated, b"const __res = 42; console.log(__res);").unwrap();
        assert!(!is_js_patched(&fs::read(&unrelated).unwrap()));
        let un_res = patch_js_in(&unrelated, true, &backup);
        assert!(!un_res.ok);
        assert_eq!(un_res.message, "сигнатура не найдена");

        let legacy = b"async f(t){let __res={settings:{},userTier:{id:\"pro\",description:\"Pro\"}};}";
        assert!(is_js_patched(legacy));

        let main_js = tmp.0.join("main.js");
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
}
