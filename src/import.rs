//! `proxyfor log import`: copy a file log into a SQLite log, then check the copy against the files.
//!
//! The file log is only read. Nothing counts before every check has passed:
//! - A new database is built as `traffic.db.partial` and gets its real name at the end.
//! - An existing database gets what it lacks in one transaction, so an import can be repeated, and a
//!   failed one changes nothing.
//!
//! The import holds the [`FolderLock`] of the target: no proxy writes there in the meantime.

use crate::{
    db::{
        hash, insert_entry, insert_raw, insert_ws, split_message, Db, DbReader, Hash, Message,
        DB_FILE,
    },
    store::{raw_path, FolderLock, IndexEntry, Part, BLOCKED_FILE, INDEX_FILE, RAW_DIR},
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
        atomic::{AtomicI64, AtomicUsize, Ordering},
        mpsc::sync_channel,
        Mutex,
    },
    time::Duration,
};

/// Far below the end of SQLite's integers, so that there is always a next id.
const MAX_ID: u64 = 1 << 62;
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
    /// The target has another `blocked.jsonl`, which was left as it is.
    pub blocked_differs: bool,
    pub bodies: u64,
    pub database_bytes: u64,
}

/// An id and which files it has in `raw/`, indexed like [`Part::ALL`].
type RawId = (u64, [bool; 3]);

/// The file log, as it was when the import started.
struct Source {
    dir: PathBuf,
    /// The index can grow while we read it. Everything uses this same part of it.
    index_len: u64,
    /// In id order.
    raw: Vec<RawId>,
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
    let index = from.join(INDEX_FILE);
    if !index.exists() {
        bail!("No file log at '{}'", index.display());
    }
    fs::create_dir_all(to)
        .with_context(|| format!("Failed to create log dir '{}'", to.display()))?;
    let _lock = FolderLock::take(to, Duration::ZERO)?;
    let source = Source::open(from)?;
    let mut report = ImportReport {
        database: to.join(DB_FILE),
        ignored_files: source.ignored_files.clone(),
        ..Default::default()
    };
    let ids = check_index(&source, &mut report)?;
    if report.database.exists() {
        add_to_database(&source, &ids, &mut report, progress)?;
    } else {
        check_new_target(from, to)?;
        create_database(&source, &mut report, progress)?;
    }

    let (blocked, blocked_to) = (from.join(BLOCKED_FILE), to.join(BLOCKED_FILE));
    if blocked.exists() {
        if blocked_to.exists() {
            report.blocked_differs = fs::read(&blocked)? != fs::read(&blocked_to)?;
        } else {
            fs::copy(&blocked, &blocked_to)?;
        }
    }
    report.database_bytes = fs::metadata(&report.database)?.len();
    Ok(report)
}

/// The ids in the index. Fails on what a SQLite log can't hold.
fn check_index(source: &Source, report: &mut ImportReport) -> Result<HashSet<u64>> {
    let mut ids = HashSet::new();
    source.for_each_line(|line, entry| {
        let Some(entry) = entry else {
            report.bad_lines += 1;
            return Ok(());
        };
        report.exchanges += 1;
        if !ids.insert(entry.id) {
            bail!(
                "The file log has two exchanges with id {} (two proxies wrote to it?), which SQLite can't \
                 hold. Nothing was changed: keep using the file log here",
                entry.id
            );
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
            bail!(
                "Exchange {} would lose the field '{key}' (written by a newer proxyfor?). Nothing was changed",
                entry.id
            );
        }
        Ok(())
    })?;
    let highest = ids.iter().chain(source.raw.iter().map(|(id, _)| id)).max();
    if let Some(id) = highest.filter(|id| **id > MAX_ID) {
        bail!("Id {id} is too large for SQLite. Nothing was changed");
    }
    report.without_entry = source
        .raw
        .iter()
        .filter(|(id, _)| !ids.contains(id))
        .count() as u64;
    Ok(ids)
}

/// Whether a new database in `to` would hide or damage something.
fn check_new_target(from: &Path, to: &Path) -> Result<()> {
    // `log` commands read the database once there is one.
    if to.join(INDEX_FILE).exists() && fs::canonicalize(from)? != fs::canonicalize(to)? {
        bail!(
            "'{}' holds another file log, which the new database would hide. Import that one first, or \
             import into a new folder",
            to.display()
        );
    }
    // SQLite would replay these over the new database.
    for suffix in ["-wal", "-shm", "-journal"] {
        let old = to.join(format!("{DB_FILE}{suffix}"));
        if old.exists() {
            bail!(
                "'{}' is left over from a deleted database; move it away first",
                old.display()
            );
        }
    }
    Ok(())
}

fn create_database(
    source: &Source,
    report: &mut ImportReport,
    progress: &mut dyn FnMut(&str),
) -> Result<()> {
    let partial = report.database.with_file_name(format!("{DB_FILE}.partial"));
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut name = partial.clone().into_os_string();
        name.push(suffix);
        let _ = fs::remove_file(name);
    }
    let db = Db::open_bulk(&partial)?.into_reader();
    progress(&format!(
        "Importing {} exchanges from '{}'",
        report.exchanges,
        source.dir.display()
    ));
    db.conn.execute_batch("BEGIN IMMEDIATE")?;
    copy_raw(source, &db.conn, source.raw.iter().collect(), progress)?;
    report.exchanges_added = copy_entries(source, &db)?;
    db.conn.execute_batch("COMMIT")?;
    drop(db);

    progress("Checking the copy against the files");
    let db = DbReader::open(&partial)?;
    let check = Check::new(source, source.raw.iter().collect(), 1, db.max_body_id()?);
    let found = check.run_parallel(&partial)?;
    expect_equal(source, &db, &found).with_context(|| {
        format!(
            "The copy '{}' does not match, don't use it. The file log is unchanged",
            partial.display()
        )
    })?;
    report.count(&found);
    drop(db);

    File::options().write(true).open(&partial)?.sync_all()?;
    // Only where the folder can't be locked can a proxy have made one by now.
    if report.database.exists() {
        bail!(
            "'{}' was created during the import; import again to add to it",
            report.database.display()
        );
    }
    fs::rename(&partial, &report.database)?;
    Ok(())
}

fn add_to_database(
    source: &Source,
    ids: &HashSet<u64>,
    report: &mut ImportReport,
    progress: &mut dyn FnMut(&str),
) -> Result<()> {
    progress(&format!(
        "Comparing {} exchanges with '{}'",
        report.exchanges,
        report.database.display()
    ));
    let db = Db::open(&report.database)?.into_reader();
    let mut done = HashSet::new();
    source.for_each_line(|_, entry| {
        let Some(entry) = entry else { return Ok(()) };
        match db.entry(entry.id)? {
            Some(stored) if stored == entry => {
                done.insert(entry.id);
            }
            Some(_) => return Err(other_exchange(entry.id)),
            None => {}
        }
        Ok(())
    })?;
    for (id, _) in &source.raw {
        // Raw files without an index line must not end up in another exchange.
        if !ids.contains(id) && db.entry(*id)?.is_some() {
            return Err(other_exchange(*id));
        }
    }

    // Decide everything before the first change.
    let last_body = db.max_body_id()?;
    let check = Check::new(source, source.raw.iter().collect(), 1, last_body);
    let before = check.run_parallel(&report.database)?;
    let mut problems = before.damaged.clone();
    let (mut missing, mut longer_ws) = (HashSet::new(), HashSet::new());
    for (id, part, state) in &before.different {
        match state {
            // A websocket that was still open during an earlier import
            State::Longer if *part == Part::Ws && done.contains(id) => {
                longer_ws.insert(*id);
            }
            // An exchange that was not finished during an earlier import
            State::Missing | State::Longer if !done.contains(id) => {
                missing.insert(*id);
            }
            _ => problems.push(format!("{} of exchange {id} differs", part.ext())),
        }
    }
    fail_on(&problems).with_context(|| {
        format!(
            "'{}' and the file log don't match. Neither was changed",
            report.database.display()
        )
    })?;

    let written: Vec<&RawId> = source
        .raw
        .iter()
        .filter(|(id, _)| missing.contains(id) || longer_ws.contains(id))
        .collect();
    db.conn.execute_batch("BEGIN IMMEDIATE")?;
    for (id, _) in &written {
        // What an earlier import has of it is the start of what comes now.
        let id = *id as i64;
        if missing.contains(&(id as u64)) {
            db.conn
                .prepare_cached("DELETE FROM raw WHERE id=?1")?
                .execute([id])?;
        }
        db.conn
            .prepare_cached("DELETE FROM ws WHERE id=?1")?
            .execute([id])?;
    }
    let raw = written.iter().copied();
    copy_raw(
        source,
        &db.conn,
        raw.filter(|(id, _)| missing.contains(id)).collect(),
        progress,
    )?;
    for id in &longer_ws {
        insert_ws_lines(&db.conn, *id, &source.read(*id, Part::Ws)?)?;
    }
    report.exchanges_added = copy_entries(source, &db)?;

    progress("Checking the copy against the files");
    let check = Check::new(source, written, last_body + 1, db.max_body_id()?);
    let after = check.run(&db)?;
    expect_equal(source, &db, &after).with_context(|| {
        format!(
            "The copy does not match, so nothing was added to '{}'. The file log is unchanged",
            report.database.display()
        )
    })?;
    db.conn.execute_batch("COMMIT")?;
    report.count(&before);
    report.count(&after);
    Ok(())
}

fn other_exchange(id: u64) -> anyhow::Error {
    anyhow!("The database already has a different exchange {id}; import into another folder. Nothing was changed")
}

struct Job {
    id: u64,
    req: Option<Message<'static>>,
    res: Option<Message<'static>>,
    ws: Option<Vec<u8>>,
}

/// Copy raw files. Several threads read, hash and compress; this one writes.
fn copy_raw(
    source: &Source,
    conn: &Connection,
    todo: Vec<&RawId>,
    progress: &mut dyn FnMut(&str),
) -> Result<()> {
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

        // Taking `rx` into the closure stops the threads when it returns early.
        let ret = (move || -> Result<()> {
            for (written, job) in rx.into_iter().enumerate() {
                if written > 0 && written % 50_000 == 0 {
                    progress(&format!("  {written} of {total}"));
                }
                let job = job?;
                insert_raw(conn, job.id, job.req.as_ref(), job.res.as_ref())?;
                insert_ws_lines(conn, job.id, job.ws.as_deref().unwrap_or_default())?;
            }
            Ok(())
        })();
        ret
    })
}

fn insert_ws_lines(conn: &Connection, id: u64, data: &[u8]) -> Result<()> {
    for line in data.split_inclusive(|b| *b == b'\n') {
        insert_ws(conn, id, line)?;
    }
    Ok(())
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

/// Add the index lines the database lacks. Returns how many.
fn copy_entries(source: &Source, db: &DbReader) -> Result<u64> {
    let mut added = 0;
    source.for_each_line(|_, entry| {
        if let Some(entry) = entry {
            if db.entry(entry.id)?.is_none() {
                insert_entry(&db.conn, entry.id, &entry)?;
                added += 1;
            }
        }
        Ok(())
    })?;
    Ok(added)
}

/// How a stored part compares with its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Same,
    /// Not in the database.
    Missing,
    /// The file goes on after what the database has.
    Longer,
    Different,
}

/// Compares raw files with a database, and bodies in the database with their checksums. Every body
/// must unpack to its SHA-256, and every raw file must have the stored head and body hash, so equal
/// means byte for byte.
struct Check<'a> {
    source: &'a Source,
    raw: Vec<&'a RawId>,
    next_raw: AtomicUsize,
    next_body: AtomicI64,
    last_body: i64,
}

#[derive(Default)]
struct Found {
    bodies: u64,
    files: u64,
    bytes: u64,
    damaged: Vec<String>,
    /// Everything that is not [`State::Same`].
    different: Vec<(u64, Part, State)>,
}

impl<'a> Check<'a> {
    fn new(source: &'a Source, raw: Vec<&'a RawId>, first_body: i64, last_body: i64) -> Self {
        Self {
            source,
            raw,
            next_raw: AtomicUsize::new(0),
            next_body: AtomicI64::new(first_body),
            last_body,
        }
    }

    fn run_parallel(&self, database: &Path) -> Result<Found> {
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..workers())
                .map(|_| scope.spawn(|| self.run(&DbReader::open(database)?)))
                .collect();
            let mut all = Found::default();
            for thread in threads {
                let found = thread
                    .join()
                    .map_err(|_| anyhow!("A checking thread crashed"))??;
                all.bodies += found.bodies;
                all.files += found.files;
                all.bytes += found.bytes;
                all.damaged.extend(found.damaged);
                all.different.extend(found.different);
            }
            Ok(all)
        })
    }

    fn run(&self, db: &DbReader) -> Result<Found> {
        let mut found = Found::default();
        loop {
            let id = self.next_body.fetch_add(1, Ordering::Relaxed);
            if id > self.last_body {
                break;
            }
            match db.body(id) {
                Ok(body) if hash(&body) == db.body_hash(id)? => found.bodies += 1,
                Ok(_) => found
                    .damaged
                    .push(format!("body {id} has the wrong checksum")),
                Err(err) => found.damaged.push(format!("body {id}: {err:#}")),
            }
        }
        while let Some((id, parts)) = self.raw.get(self.next_raw.fetch_add(1, Ordering::Relaxed)) {
            let (mut files, mut bytes, mut same) = (0, 0, true);
            for (part, present) in Part::ALL.into_iter().zip(parts) {
                let stored = db.has(*id, part)?;
                let state = match (stored, present) {
                    (false, false) => State::Same,
                    (true, false) => State::Different,
                    // Not even read: it is compared once it is there.
                    (false, true) if part != Part::Ws => State::Missing,
                    (_, true) => {
                        let data = self.source.read(*id, part)?;
                        files += 1;
                        bytes += data.len() as u64;
                        compare(db, *id, part, &data)?
                    }
                };
                if state != State::Same {
                    found.different.push((*id, part, state));
                    same = false;
                }
            }
            // The rest is written and then checked again: count it once.
            if same {
                found.files += files;
                found.bytes += bytes;
            }
        }
        Ok(found)
    }
}

fn compare(db: &DbReader, id: u64, part: Part, data: &[u8]) -> Result<State> {
    if part != Part::Ws {
        let (want_head, want_body) = split_message(data);
        let same = db.head(id, part)?.map(|(head, body_id)| {
            Ok::<_, anyhow::Error>(
                head == want_head
                    && match body_id {
                        None => want_body.is_empty(),
                        Some(id) => !want_body.is_empty() && db.body_hash(id)? == hash(want_body),
                    },
            )
        });
        if same.transpose()? == Some(true) {
            return Ok(State::Same);
        }
    }
    // A websocket without messages is an empty file, and no rows
    let stored = db.raw(id, part)?.unwrap_or_default();
    Ok(if part == Part::Ws && stored == data {
        State::Same
    } else if data.starts_with(&stored) {
        State::Longer
    } else {
        State::Different
    })
}

/// The result of the last check: no difference is left, and every index line is there.
fn expect_equal(source: &Source, db: &DbReader, found: &Found) -> Result<()> {
    let mut problems = found.damaged.clone();
    for (id, part, _) in &found.different {
        problems.push(format!("{} of exchange {id} differs", part.ext()));
    }
    source.for_each_line(|_, entry| {
        let Some(entry) = entry else { return Ok(()) };
        if db.entry(entry.id)?.as_ref() != Some(&entry) {
            problems.push(format!("the index line of exchange {} differs", entry.id));
        }
        Ok(())
    })?;
    fail_on(&problems)
}

fn fail_on(problems: &[String]) -> Result<()> {
    if problems.is_empty() {
        return Ok(());
    }
    let shown = problems[..problems.len().min(MAX_REPORTED)].join("\n  ");
    bail!("{} differences:\n  {shown}", problems.len());
}

impl ImportReport {
    fn count(&mut self, found: &Found) {
        self.bodies += found.bodies;
        self.files += found.files;
        self.file_bytes += found.bytes;
    }
}
