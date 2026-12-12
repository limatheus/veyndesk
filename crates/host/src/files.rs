//! Files sent by a viewer: written to `<name>.part` in the user's Downloads folder, renamed
//! to a free name once complete. Never overwrites anything; partial files are removed when a
//! transfer fails, is cancelled or its session ends.
//!
//! In the Windows service the host runs as SYSTEM: every path operation then runs inside the
//! user context set with [`set_user_context`] (impersonating the signed-in user), so a viewer
//! can only write where that user could.

use base64::Engine as _;
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use veyndesk_protocol::{FILE_CHUNK, FILE_MAX_SIZE};

type DirProvider = Box<dyn Fn() -> Option<PathBuf> + Send + Sync>;
static DOWNLOAD_DIR: OnceLock<DirProvider> = OnceLock::new();
type UserContext = Box<dyn Fn() -> Result<Box<dyn std::any::Any>, String> + Send + Sync>;
static USER_CONTEXT: OnceLock<UserContext> = OnceLock::new();

/// Runs file operations as another user: `f` starts it and returns a guard that ends it when
/// dropped (on the same thread; nothing here awaits while holding it).
pub fn set_user_context(f: impl Fn() -> Result<Box<dyn std::any::Any>, String> + Send + Sync + 'static) {
    let _ = USER_CONTEXT.set(Box::new(f));
}

fn as_user() -> Result<Option<Box<dyn std::any::Any>>, String> {
    USER_CONTEXT.get().map(|f| f()).transpose()
}

/// Where received files go. Set by the Windows service worker (which runs as SYSTEM) to the
/// signed-in user's Downloads folder; `None` refuses files (e.g. nobody is signed in).
pub fn set_download_dir_provider(f: impl Fn() -> Option<PathBuf> + Send + Sync + 'static) {
    let _ = DOWNLOAD_DIR.set(Box::new(f));
}

fn download_dir() -> Option<PathBuf> {
    match DOWNLOAD_DIR.get() {
        Some(f) => f(),
        None => dirs::download_dir().or_else(|| dirs::home_dir().map(|h| h.join("Downloads"))),
    }
}

struct Incoming {
    dir: PathBuf,
    name: String,
    part: PathBuf,
    file: File,
    size: u64,
    received: u64,
}

/// Transfers in progress, by (session, viewer's file id).
#[derive(Default)]
pub struct Transfers {
    map: HashMap<(u32, u32), Incoming>,
}

/// A finished file.
pub struct Saved {
    pub name: String,
    pub path: PathBuf,
}

impl Transfers {
    /// Returns the bytes received so far (0) or why the file is refused.
    pub fn start(&mut self, sid: u32, id: u32, name: &str, size: u64) -> Result<u64, String> {
        if self.map.contains_key(&(sid, id)) {
            return Err("duplicate file id".into());
        }
        if size > FILE_MAX_SIZE {
            return Err("file_too_big".into());
        }
        let name = safe_name(name);
        // Resolve the folder first: finding the user's Downloads needs SYSTEM's own rights.
        let dir = download_dir().ok_or("no_download_dir")?;
        let _user = as_user()?;
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let part = free_path(&dir, &format!("{name}.part"));
        let file = File::create_new(&part).map_err(|e| e.to_string())?;
        self.map.insert((sid, id), Incoming { dir, name, part, file, size, received: 0 });
        Ok(0)
    }

    /// Writes the next piece; returns the bytes received so far.
    pub fn chunk(&mut self, sid: u32, id: u32, offset: u64, data: &str) -> Result<u64, String> {
        let t = self.map.get_mut(&(sid, id)).ok_or("unknown file")?;
        let r = (|| {
            if offset != t.received {
                return Err(format!("expected offset {}, got {offset}", t.received));
            }
            let bytes = base64::engine::general_purpose::STANDARD.decode(data).map_err(|e| e.to_string())?;
            if bytes.len() > FILE_CHUNK || t.received + bytes.len() as u64 > t.size {
                return Err("more data than announced".into());
            }
            t.file.write_all(&bytes).map_err(|e| e.to_string())?;
            t.received += bytes.len() as u64;
            Ok(t.received)
        })();
        if r.is_err() {
            self.cancel(sid, id);
        }
        r
    }

    /// Checks the size and moves the file to its final name.
    pub fn end(&mut self, sid: u32, id: u32) -> Result<Saved, String> {
        let mut t = self.map.remove(&(sid, id)).ok_or("unknown file")?;
        let _user = match as_user() {
            Ok(u) => u,
            Err(e) => {
                drop(t.file); // the .part stays: we may not delete as SYSTEM in the user's folder
                return Err(e);
            }
        };
        if t.received != t.size {
            let _ = std::fs::remove_file(&t.part);
            return Err(format!("incomplete: {} of {} bytes", t.received, t.size));
        }
        // No sync_all: forcing a multi-GB file to disk here would stall input and video for
        // every session (this runs on the connection loop). The OS writes it out normally.
        let r = t.file.flush();
        drop(t.file);
        let path = free_path(&t.dir, &t.name);
        match r.and_then(|_| std::fs::rename(&t.part, &path)) {
            Ok(()) => {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(t.name);
                Ok(Saved { name, path })
            }
            Err(e) => {
                let _ = std::fs::remove_file(&t.part);
                Err(e.to_string())
            }
        }
    }

    pub fn cancel(&mut self, sid: u32, id: u32) {
        if let Some(t) = self.map.remove(&(sid, id)) {
            drop(t.file);
            if let Ok(_user) = as_user() {
                let _ = std::fs::remove_file(&t.part);
            }
        }
    }

    /// The session ended: drop its unfinished files.
    pub fn end_session(&mut self, sid: u32) {
        let ids: Vec<u32> = self.map.keys().filter(|(s, _)| *s == sid).map(|(_, id)| *id).collect();
        for id in ids {
            self.cancel(sid, id);
        }
    }
}

/// Only the last path component, without characters Windows / macOS / Linux reject, and not
/// a reserved Windows device name. Never empty, never hidden.
fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut s: String = base
        .chars()
        .map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c })
        .collect();
    s = s.trim().trim_start_matches('.').trim_end_matches(['.', ' ']).to_string();
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4);
    if reserved {
        s = format!("_{s}");
    }
    if s.is_empty() {
        s = "file".into();
    }
    // Keep room for " (99)" and ".part" under the usual 255-byte limit.
    while s.len() > 200 {
        s.pop();
    }
    s
}

/// `dir/name`, or `dir/stem (2).ext`, … — the first that doesn't exist.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .expect("unbounded")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_safe() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name(r"C:\Windows\evil.exe"), "evil.exe");
        assert_eq!(safe_name("a<b>c:d?.txt"), "a_b_c_d_.txt");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_name("com1"), "_com1");
        assert_eq!(safe_name("..."), "file");
        assert_eq!(safe_name("report. "), "report");
    }

    #[test]
    fn receive_into_a_free_name() {
        let dir = std::env::temp_dir().join(format!("veyndesk-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"old").unwrap();
        let d = dir.clone();
        set_download_dir_provider(move || Some(d.clone()));
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        let mut t = Transfers::default();
        assert_eq!(t.start(1, 7, "a.txt", 5), Ok(0));
        assert_eq!(t.chunk(1, 7, 0, &b64(b"hel")), Ok(3));
        assert!(t.chunk(1, 7, 0, &b64(b"lo")).is_err(), "wrong offset cancels");
        assert!(!dir.join("a.txt.part").exists());

        assert_eq!(t.start(1, 8, "a.txt", 5), Ok(0));
        t.chunk(1, 8, 0, &b64(b"hello")).unwrap();
        let saved = t.end(1, 8).unwrap();
        assert_eq!(saved.name, "a (2).txt");
        assert_eq!(std::fs::read(&saved.path).unwrap(), b"hello");
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"old", "never overwrites");

        assert_eq!(t.start(1, 9, "b.bin", 4), Ok(0));
        t.chunk(1, 9, 0, &b64(b"ab")).unwrap();
        assert!(t.end(1, 9).is_err(), "incomplete");
        assert_eq!(t.start(2, 1, "c.bin", 4), Ok(0));
        t.end_session(2);
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left.len(), 2, "only a.txt and a (2).txt: {left:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
