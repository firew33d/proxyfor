//! `proxyfor log import`: copy a file log into a SQLite log, then check the copy against the files.
//!
//! The file log is only read. A new database is built as `traffic.db.partial` and gets its real
//! name after every check passed, so a stopped or failed import never looks like a usable log.
//! Importing into an existing database adds what is missing, so an import can be repeated.

use crate::{
    db::{
        hash, insert_entry, insert_raw, insert_ws, split_message, Db, DbReader, Hash, Message,
        DB_FILE,
    },
    store::{raw_path, IndexEntry, Part, BLOCKED_FILE, INDEX_FILE, RAW_DIR},
};

use anyhow::{anyhow, bail, Context, Result};
use rusqlite::Connection;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc::sync_channel,
        Mutex,
    },
};

/// Exchanges per transaction. Small enough that a running proxy is never locked out for long.
const BATCH: usize = 1000;
const MAX_REPORTED: usize = 10;

#[derive(Debug, Default)]
pub struct ImportReport {
    pub database: PathBuf,
    /// Index lines found, and how many of them are new in the database.
    pub exchanges: u64,
    pub exchanges_added: u64,
    /// Raw files found and compared, and their total size.
    pub files: u64,
    pub file_bytes: u64,
    /// Ids with raw files but no index line (the proxy was stopped mid-write). They are kept.
    pub without_entry: u64,
    /// Index lines that can't be parsed. `log` commands never showed these either.
    pub bad_lines: u64,
    /// Names in `raw/` that are not part of the log. Not imported.
    pub ignored_files: Vec<String>,
    pub bodies: u64,
    pub database_bytes: u64,
}

/// The file log, as it was when the import started.
struct Source {
    dir: PathBuf,
    /// The index can grow while we read it. Everything uses this same part of it.
    index_len: u64,
    /// `(id, parts)` in id order, `parts` indexed like [`Part::ALL`].
    raw: Vec<(u64, [bool; 3])>,
    ignored_files: Vec<String>,
}

impl Source {
    fn open(dir: &Path) -> Result<Self> {
        let index = dir.join(INDEX_FILE);
        // Index first: the proxy writes raw files before the index line, so each line read here
        // has its files in the listing below.
        let index_len = fs::metadata(&index)
            .with_context(|| format!("No file log at '{}'", index.display()))?
            .len();
        let mut ids: HashMap<u64, [bool; 3]> = HashMap::new();
        let mut ignored_files = vec![];
        let raw_dir = dir.join(RAW_DIR);
        for file in fs::read_dir(&raw_dir)
            .with_context(|| format!("Failed to read '{}'", raw_dir.display()))?
        {
            let name = file?.file_name().to_string_lossy().to_string();
            let known = name.split_once('.').and_then(|(id, ext)| {
                let id: u64 = id.parse().ok()?;
                let part = Part::ALL.iter().position(|p| p.ext() == ext)?;
                (format!("{id:06}.{ext}") == name).then_some((id, part))
            });
            match known {
                Some((id, part)) => ids.entry(id).or_default()[part] = true,
                None => ignored_files.push(name),
            }
        }
        let mut raw: Vec<_> = ids.into_iter().collect();
        raw.sort_unstable_by_key(|(id, _)| *id);
        ignored_files.sort();
        Ok(Self {
            dir: dir.to_path_buf(),
            index_len,
            raw,
            ignored_files,
        })
    }

    /// Call `f` for every index line; the entry is `None` when the line can't be parsed.
    fn for_each_line(
        &self,
        mut f: impl FnMut(&[u8], Option<IndexEntry>) -> Result<()>,
    ) -> Result<()> {
        let mut index = BufReader::new(File::open(self.dir.join(INDEX_FILE))?.take(self.index_len));
        let mut line = vec![];
        loop {
            line.clear();
            if index.read_until(b'\n', &mut line)? == 0 {
                return Ok(());
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            f(&line, serde_json::from_slice(&line).ok())?;
        }
    }

    fn read(&self, id: u64, part: Part) -> Result<Vec<u8>> {
        let path = raw_path(&self.dir.join(RAW_DIR), id, part.ext());
        fs::read(&path).with_context(|| format!("Failed to read '{}'", path.display()))
    }
}

/// Import the file log in `from` into the log folder `to`. They can be the same folder.
pub fn import(from: &Path, to: &Path, progress: &mut dyn FnMut(&str)) -> Result<ImportReport> {
    let source = Source::open(from)?;
    fs::create_dir_all(to)
        .with_context(|| format!("Failed to create log dir '{}'", to.display()))?;
    let database = to.join(DB_FILE);
    let is_new = !database.exists();
    let target = if is_new {
        let partial = to.join(format!("{DB_FILE}.partial"));
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut name = partial.clone().into_os_string();
            name.push(suffix);
            let _ = fs::remove_file(name);
        }
        partial
    } else {
        database.clone()
    };
    let mut report = ImportReport {
        database: database.clone(),
        without_entry: 0,
        ignored_files: source.ignored_files.clone(),
        ..Default::default()
    };

    let db = if is_new {
        Db::open_bulk(&target)?
    } else {
        Db::open(&target)?
    };
    let done = check_ids(&source, &DbReader::open(&target)?, &mut report)?;
    progress(&format!(
        "Importing {} exchanges from '{}'",
        report.exchanges,
        from.display()
    ));
    copy_raw(&source, &db, &done, progress)?;
    report.exchanges_added = copy_entries(&source, &db, &done)?;
    drop(db);

    progress("Checking the copy against the files");
    verify(&source, &target, &mut report).with_context(|| {
        format!(
            "The copy '{}' does not match, don't use it. The file log is unchanged",
            target.display()
        )
    })?;

    if is_new {
        File::options().write(true).open(&target)?.sync_all()?;
        fs::rename(&target, &database)?;
    }
    let (blocked, blocked_to) = (from.join(BLOCKED_FILE), to.join(BLOCKED_FILE));
    if blocked.exists() && !blocked_to.exists() {
        fs::copy(&blocked, &blocked_to)?;
    }
    report.database_bytes = fs::metadata(&database)?.len();
    Ok(report)
}

/// Before anything is written: the ids that are complete in the database already. Fails when the
/// database uses one of the ids for a different exchange.
fn check_ids(source: &Source, db: &DbReader, report: &mut ImportReport) -> Result<HashSet<u64>> {
    let mut seen = HashSet::new();
    let mut done = HashSet::new();
    source.for_each_line(|_, entry| {
        let Some(entry) = entry else {
            report.bad_lines += 1;
            return Ok(());
        };
        report.exchanges += 1;
        if !seen.insert(entry.id) {
            bail!(
                "The file log has two exchanges with id {} (two proxies wrote to it?), which SQLite can't \
                 hold. Nothing was changed: keep using the file log here",
                entry.id
            );
        }
        match db.entry(entry.id)? {
            Some(stored) if stored == entry => {
                done.insert(entry.id);
            }
            Some(_) => bail!(
                "The database already has a different exchange {}; import into another folder",
                entry.id
            ),
            None => {}
        }
        Ok(())
    })?;
    report.without_entry = source
        .raw
        .iter()
        .filter(|(id, _)| !seen.contains(id))
        .count() as u64;
    Ok(done)
}

struct Job {
    id: u64,
    req: Option<Message<'static>>,
    res: Option<Message<'static>>,
    ws: Option<Vec<u8>>,
}

/// Copy the raw files. Several threads read, hash and compress; this one writes.
fn copy_raw(
    source: &Source,
    db: &Db,
    done: &HashSet<u64>,
    progress: &mut dyn FnMut(&str),
) -> Result<()> {
    let todo: Vec<_> = source
        .raw
        .iter()
        .filter(|(id, _)| !done.contains(id))
        .collect();
    let total = todo.len();
    let next = AtomicUsize::new(0);
    // Bodies already sent to the writer. A hash is added after its body was sent, so the writer
    // always has the body before the first message that only refers to it.
    let sent: Mutex<HashSet<Hash>> = Mutex::default();
    let (tx, rx) = sync_channel::<Result<Job>>(32);
    std::thread::scope(|scope| {
        for _ in 0..workers() {
            let tx = tx.clone();
            let (todo, next, sent) = (&todo, &next, &sent);
            scope.spawn(move || {
                while let Some((id, parts)) = todo.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let job = read_job(source, *id, parts, sent);
                    let hashes: Vec<Hash> = job
                        .iter()
                        .flat_map(|j| [&j.req, &j.res])
                        .flatten()
                        .filter(|m| m.packed.is_some())
                        .filter_map(|m| m.body)
                        .collect();
                    let failed = job.is_err();
                    if tx.send(job).is_err() || failed {
                        return;
                    }
                    if !hashes.is_empty() {
                        sent.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .extend(hashes);
                    }
                }
            });
        }
        drop(tx);

        let conn = db.lock();
        let mut written = 0;
        // Taking `rx` into the closure stops the threads when it returns early.
        let ret = (move || -> Result<()> {
            for job in rx {
                let job = job?;
                if written % BATCH == 0 {
                    if written > 0 {
                        conn.execute_batch("COMMIT")?;
                    }
                    conn.execute_batch("BEGIN IMMEDIATE")?;
                }
                insert_job(&conn, &job)?;
                written += 1;
                if written % 50_000 == 0 {
                    progress(&format!("  {written} of {total}"));
                }
            }
            if written > 0 {
                conn.execute_batch("COMMIT")?;
            }
            Ok(())
        })();
        ret
    })
}

fn workers() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 6))
}

fn read_job(
    source: &Source,
    id: u64,
    parts: &[bool; 3],
    sent: &Mutex<HashSet<Hash>>,
) -> Result<Job> {
    let known = |hash: &Hash| {
        Ok(sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(hash))
    };
    let message = |part: Part, present: bool| -> Result<Option<Message<'static>>> {
        if !present {
            return Ok(None);
        }
        let data = source.read(id, part)?;
        Ok(Some(Message::new(&data, known)?.into_owned()))
    };
    Ok(Job {
        id,
        req: message(Part::Req, parts[0])?,
        res: message(Part::Res, parts[1])?,
        ws: if parts[2] {
            Some(source.read(id, Part::Ws)?)
        } else {
            None
        },
    })
}

fn insert_job(conn: &Connection, job: &Job) -> Result<()> {
    insert_raw(conn, job.id, job.req.as_ref(), job.res.as_ref())?;
    // Left over from an import that was stopped
    conn.prepare_cached("DELETE FROM ws WHERE id=?1")?
        .execute([job.id as i64])?;
    for line in job
        .ws
        .iter()
        .flat_map(|ws| ws.split_inclusive(|b| *b == b'\n'))
    {
        insert_ws(conn, job.id, line)?;
    }
    Ok(())
}

/// Index lines last: an exchange counts as imported once its entry is there.
fn copy_entries(source: &Source, db: &Db, done: &HashSet<u64>) -> Result<u64> {
    let conn = db.lock();
    let mut added = 0;
    source.for_each_line(|_, entry| {
        if let Some(entry) = entry.filter(|e| !done.contains(&e.id)) {
            if added % BATCH as u64 == 0 {
                if added > 0 {
                    conn.execute_batch("COMMIT")?;
                }
                conn.execute_batch("BEGIN IMMEDIATE")?;
            }
            insert_entry(&conn, entry.id, &entry)?;
            added += 1;
        }
        Ok(())
    })?;
    if added > 0 {
        conn.execute_batch("COMMIT")?;
    }
    Ok(added)
}

/// Read everything again, from both sides. Every body must unpack to its SHA-256, and every raw
/// file must have the stored head and body hash, so equal means byte for byte.
fn verify(source: &Source, database: &Path, report: &mut ImportReport) -> Result<()> {
    let problems: Mutex<Vec<String>> = Mutex::default();
    let add = |text: String| {
        problems
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(text)
    };

    let db = DbReader::open(database)?;
    let last_body = db.max_body_id()?;
    let next_body = AtomicUsize::new(1);
    let next_raw = AtomicUsize::new(0);
    let totals = std::thread::scope(|scope| -> Result<(u64, u64, u64)> {
        let threads: Vec<_> = (0..workers())
            .map(|_| {
                scope.spawn(|| -> Result<(u64, u64, u64)> {
                    let db = DbReader::open(database)?;
                    let (mut bodies, mut files, mut bytes) = (0, 0, 0);
                    loop {
                        let id = next_body.fetch_add(1, Ordering::Relaxed) as i64;
                        if id > last_body {
                            break;
                        }
                        match db.body(id) {
                            Ok(body) if hash(&body) == db.body_hash(id)? => bodies += 1,
                            Ok(_) => add(format!("body {id} has the wrong checksum")),
                            Err(err) => add(format!("body {id}: {err:#}")),
                        }
                    }
                    while let Some((id, parts)) =
                        source.raw.get(next_raw.fetch_add(1, Ordering::Relaxed))
                    {
                        for (part, present) in Part::ALL.into_iter().zip(parts) {
                            let data = present.then(|| source.read(*id, part)).transpose()?;
                            if let Some(data) = &data {
                                files += 1;
                                bytes += data.len() as u64;
                            }
                            if !same(&db, *id, part, data.as_deref())? {
                                add(format!("{} of exchange {id} differs", part.ext()));
                            }
                        }
                    }
                    Ok((bodies, files, bytes))
                })
            })
            .collect();
        let mut sum = (0, 0, 0);
        for thread in threads {
            let part = thread
                .join()
                .map_err(|_| anyhow!("A checking thread crashed"))??;
            sum = (sum.0 + part.0, sum.1 + part.1, sum.2 + part.2);
        }
        Ok(sum)
    })?;
    (report.bodies, report.files, report.file_bytes) = totals;

    source.for_each_line(|line, entry| {
        let Some(entry) = entry else { return Ok(()) };
        if db.entry(entry.id)?.as_ref() != Some(&entry) {
            add(format!("the index line of exchange {} differs", entry.id));
        }
        // A field this version does not know would be dropped silently
        let line: Value = serde_json::from_slice(line)?;
        let known = serde_json::to_value(&entry)?;
        let lost = line.as_object().into_iter().flatten().find(|(key, value)| {
            known.get(key) != Some(value)
                && !matches!(value, Value::Null | Value::Bool(false))
                && value.as_str() != Some("")
        });
        if let Some((key, _)) = lost {
            add(format!(
                "exchange {} would lose the field '{key}'",
                entry.id
            ));
        }
        Ok(())
    })?;

    let problems = problems.into_inner().unwrap_or_else(|e| e.into_inner());
    if !problems.is_empty() {
        let shown = problems[..problems.len().min(MAX_REPORTED)].join("\n  ");
        bail!("{} differences:\n  {shown}", problems.len());
    }
    Ok(())
}

fn same(db: &DbReader, id: u64, part: Part, data: Option<&[u8]>) -> Result<bool> {
    if part == Part::Ws {
        // A websocket without messages is an empty file, and no rows
        let stored = db.raw(id, part)?.unwrap_or_default();
        return Ok(stored == data.unwrap_or_default());
    }
    Ok(match (db.head(id, part)?, data) {
        (None, None) => true,
        (Some((head, body_id)), Some(data)) => {
            let (want_head, want_body) = split_message(data);
            head == want_head
                && match body_id {
                    None => want_body.is_empty(),
                    Some(body_id) => {
                        !want_body.is_empty() && db.body_hash(body_id)? == hash(want_body)
                    }
                }
        }
        _ => false,
    })
}
