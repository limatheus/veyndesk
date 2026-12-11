//! Connection history: who connected to this computer, when, from where and for how long,
//! plus refused attempts. One JSON object per line in `history.jsonl` next to `host.json`
//! (so in service mode it is only readable by SYSTEM / Administrators, and the app asks the
//! worker for it). Kept to the last [`KEEP`] entries.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use veyndesk_protocol::Permissions;

const KEEP: usize = 500;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    /// Unix time, milliseconds.
    pub at: u64,
    pub ip: String,
    #[serde(flatten)]
    pub kind: Kind,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Kind {
    /// A session started. `unattended`: nobody at this computer clicked Accept (permanent
    /// password, or approval turned off).
    Connected { sid: u32, unattended: bool, perms: Permissions },
    Ended { sid: u32, secs: u64 },
    /// The local user clicked Deny.
    Denied,
    /// Nobody answered the Accept/Deny prompt.
    NoAnswer,
    WrongPassword,
    /// Refused after too many wrong passwords.
    TooManyAttempts,
}

fn path() -> PathBuf {
    crate::config::config_path().with_file_name("history.jsonl")
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Appends an entry (best effort: history must never break a session).
pub fn record(ip: &str, kind: Kind) {
    if cfg!(test) {
        return; // unit tests must not touch the real history
    }
    let entry = Entry { at: now_ms(), ip: ip.to_string(), kind };
    if let Err(e) = append(&entry) {
        tracing::warn!("cannot write connection history: {e}");
    }
}

fn append(entry: &Entry) -> std::io::Result<()> {
    let p = path();
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Trim now and then: rewrite with the newest KEEP entries once the file is ~2× that.
    if std::fs::metadata(&p).map(|m| m.len() > (KEEP as u64) * 2 * 160).unwrap_or(false) {
        let keep = load(KEEP);
        let mut out = String::new();
        for e in keep.iter().rev() {
            out += &serde_json::to_string(e).unwrap_or_default();
            out.push('\n');
        }
        let tmp = p.with_extension("jsonl.tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(&tmp, &p)?;
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p)?;
    writeln!(f, "{}", serde_json::to_string(entry).unwrap_or_default())
}

/// The newest `limit` entries, newest first. Unreadable lines are skipped.
pub fn load(limit: usize) -> Vec<Entry> {
    let Ok(s) = std::fs::read_to_string(path()) else { return vec![] };
    let mut v: Vec<Entry> = s.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    v.reverse();
    v.truncate(limit);
    v
}

/// Deletes the history.
pub fn clear() -> std::io::Result<()> {
    match std::fs::remove_file(path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format() {
        let e = Entry {
            at: 1,
            ip: "1.2.3.4".into(),
            kind: Kind::Connected { sid: 3, unattended: false, perms: Permissions::VIEW_ONLY },
        };
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(
            s,
            r#"{"at":1,"ip":"1.2.3.4","event":"connected","sid":3,"unattended":false,"perms":{"control":false,"clipboard":false,"files":false}}"#
        );
        assert_eq!(serde_json::from_str::<Entry>(&s).unwrap(), e);
        let w: Entry = serde_json::from_str(r#"{"at":2,"ip":"x","event":"wrong_password"}"#).unwrap();
        assert_eq!(w.kind, Kind::WrongPassword);
    }
}
