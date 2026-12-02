//! On-disk traffic log: one `index.jsonl` line per exchange plus raw HTTP files.
//!
//! ```text
//! <log-dir>/
//!   index.jsonl        one IndexEntry per line, appended when an exchange completes
//!   raw/000123.req     raw request: request line, headers, blank line, body (capped)
//!   raw/000123.res     raw response: status line, headers, blank line, decoded body (capped)
//!   raw/000123.ws      websocket messages, one JSON object per line
//! ```
//!
//! IDs are allocated when a logged exchange starts, so they keep start order and survive restarts
//! (the next id is one past the highest id seen in the index or the raw folder).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

pub const INDEX_FILE: &str = "index.jsonl";
pub const RAW_DIR: &str = "raw";
/// Requests refused by `--enforce-scope`, one JSON object per line.
pub const BLOCKED_FILE: &str = "blocked.jsonl";

/// One line of `index.jsonl`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IndexEntry {
    pub id: u64,
    /// Start time, RFC 3339 UTC.
    pub ts: String,
    /// Duration in milliseconds, from request start to response body end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    /// Agent tag (from the agent header or the proxy-auth username).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub req_mime: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub res_mime: String,
    /// Request body bytes seen on the wire.
    #[serde(default)]
    pub req_size: u64,
    /// Response body bytes seen on the wire (possibly compressed).
    #[serde(default)]
    pub res_size: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub req_truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub res_truncated: bool,
    /// Why the response body was not stored, e.g. `media`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub res_skipped: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ws: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Writer side of the log. Shared by every connection of a running proxy.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    raw_dir: PathBuf,
    next_id: AtomicU64,
    index: Mutex<File>,
}

impl Store {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let raw_dir = dir.join(RAW_DIR);
        fs::create_dir_all(&raw_dir)
            .with_context(|| format!("Failed to create log dir '{}'", raw_dir.display()))?;
        let index_path = dir.join(INDEX_FILE);
        let max_id = max_id_in_index(&index_path).max(max_id_in_raw(&raw_dir));
        let index = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&index_path)
            .with_context(|| format!("Failed to open '{}'", index_path.display()))?;
        Ok(Self {
            dir,
            raw_dir,
            next_id: AtomicU64::new(max_id + 1),
            index: Mutex::new(index),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Write the raw files first, then the index line, so the index never points at missing files.
    pub fn write(
        &self,
        entry: &IndexEntry,
        raw_req: Option<&[u8]>,
        raw_res: Option<&[u8]>,
    ) -> Result<()> {
        if let Some(data) = raw_req {
            fs::write(raw_path(&self.raw_dir, entry.id, "req"), data)?;
        }
        if let Some(data) = raw_res {
            fs::write(raw_path(&self.raw_dir, entry.id, "res"), data)?;
        }
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index.write_all(&line)?;
        Ok(())
    }

    /// Append one JSON line to `blocked.jsonl`: a request refused by `--enforce-scope`.
    pub fn write_blocked(&self, entry: &serde_json::Value) -> Result<()> {
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        let _index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(BLOCKED_FILE))?
            .write_all(&line)?;
        Ok(())
    }

    /// Open (append) the websocket message file for an exchange.
    pub fn open_ws(&self, id: u64) -> Result<File> {
        let path = raw_path(&self.raw_dir, id, "ws");
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("Failed to open '{}'", path.display()))
    }
}

pub fn raw_path(raw_dir: &Path, id: u64, ext: &str) -> PathBuf {
    raw_dir.join(format!("{id:06}.{ext}"))
}

/// Read every parseable line of the index. A torn last line (proxy killed mid-write) is skipped.
pub fn read_index(dir: &Path) -> Result<Vec<IndexEntry>> {
    let path = dir.join(INDEX_FILE);
    let file = File::open(&path).with_context(|| {
        format!(
            "No traffic log at '{}' (is the proxy logging to this folder?)",
            path.display()
        )
    })?;
    let mut entries: Vec<IndexEntry> = BufReader::new(file)
        .lines()
        .map_while(|line| line.ok())
        .filter_map(|line| serde_json::from_str(&line).ok())
        .collect();
    entries.sort_by_key(|v| v.id);
    Ok(entries)
}

fn max_id_in_index(path: &Path) -> u64 {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(|line| line.ok())
        .filter_map(|line| serde_json::from_str::<IndexEntry>(&line).ok())
        .map(|v| v.id)
        .max()
        .unwrap_or(0)
}

fn max_id_in_raw(raw_dir: &Path) -> u64 {
    let Ok(read_dir) = fs::read_dir(raw_dir) else {
        return 0;
    };
    read_dir
        .filter_map(|v| v.ok())
        .filter_map(|v| {
            let name = v.file_name();
            let name = name.to_str()?;
            name.split('.').next()?.parse::<u64>().ok()
        })
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64) -> IndexEntry {
        IndexEntry {
            id,
            ts: "2026-01-01T00:00:00Z".into(),
            method: "GET".into(),
            url: format!("http://a.test/{id}"),
            host: "a.test".into(),
            path: format!("/{id}"),
            ..Default::default()
        }
    }

    #[test]
    fn ids_continue_after_reopen() {
        let dir = std::env::temp_dir().join(format!("proxyfor-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let store = Store::open(&dir).unwrap();
            for _ in 0..3 {
                let id = store.alloc_id();
                store
                    .write(&entry(id), Some(b"GET / HTTP/1.1\r\n\r\n"), None)
                    .unwrap();
            }
        }
        // a torn last line must not break reading
        let mut index = OpenOptions::new()
            .append(true)
            .open(dir.join(INDEX_FILE))
            .unwrap();
        index.write_all(b"{\"id\":9,\"ts\"").unwrap();
        // an orphan raw file (killed before the index line) must not get its id reused
        fs::write(raw_path(&dir.join(RAW_DIR), 7, "req"), b"x").unwrap();

        let store = Store::open(&dir).unwrap();
        assert_eq!(store.alloc_id(), 8);
        let ids: Vec<u64> = read_index(&dir).unwrap().iter().map(|v| v.id).collect();
        assert_eq!(ids, vec![1, 2, 3]);
        let _ = fs::remove_dir_all(&dir);
    }
}
