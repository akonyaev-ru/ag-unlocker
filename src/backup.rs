use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// SHA-1 (первые 12 hex-символов; совместим с backup_key из Python-версии).
pub fn sha1_hex12(input: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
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
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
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

pub fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn legacy_exe_dir() -> Option<PathBuf> {
    env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf))
}

#[cfg(target_os = "macos")]
pub fn data_dir() -> PathBuf {
    home_dir().join("Library").join("Application Support").join("ag-unlocker")
}

#[cfg(windows)]
pub fn data_dir() -> PathBuf {
    env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(home_dir)
        .join("ag-unlocker")
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn data_dir() -> PathBuf {
    env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local").join("share"))
        .join("ag-unlocker")
}

pub fn backup_dir() -> PathBuf {
    data_dir().join("backup")
}

pub fn legacy_backup_dir() -> Option<PathBuf> {
    legacy_exe_dir().map(|d| d.join("backup")).filter(|d| d != &backup_dir())
}

pub fn paths_file() -> PathBuf {
    data_dir().join("paths.txt")
}

pub fn legacy_paths_file() -> Option<PathBuf> {
    legacy_exe_dir().map(|d| d.join("paths.txt")).filter(|p| p != &paths_file())
}

pub fn backup_key(p: &Path) -> String {
    let s = p.to_string_lossy();
    if cfg!(windows) {
        sha1_hex12(s.to_lowercase().as_bytes())
    } else {
        sha1_hex12(s.as_bytes())
    }
}

pub fn backup_path_in(dir: &Path, p: &Path) -> PathBuf {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("target");
    dir.join(format!("{name}.{}", backup_key(p)))
}

pub fn is_busy_err(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5 | 26 | 32))
}

pub fn write_atomic(p: &Path, data: &[u8]) -> io::Result<()> {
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

pub fn save_backup_in(dir: &Path, p: &Path, overwrite: bool) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let dst = backup_path_in(dir, p);
    if overwrite || !dst.exists() {
        let data = fs::read(p)?;
        write_atomic(&dst, &data)?;
    }
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_hex12_known_vectors() {
        assert_eq!(sha1_hex12(b""), "da39a3ee5e6b");
        assert_eq!(sha1_hex12(b"abc"), "a9993e364706");
        assert_eq!(sha1_hex12(b"ag-unlocker"), sha1_hex12(b"ag-unlocker"));
        assert_ne!(sha1_hex12(b"path/a"), sha1_hex12(b"path/b"));
    }
}
