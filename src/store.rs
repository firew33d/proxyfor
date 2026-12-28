//! On-disk traffic log, in one of two formats. New log folders use SQLite (see [`crate::db`]).
//! Folders that already hold a file log keep it:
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
//! (the next id is one past the highest id seen in the database, the index or the raw folder).

use crate::db::{Db, DbReader, Outcome, Prefilter, DB_FILE};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    future::Future,
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{channel, Receiver, Sender},
        Arc, Mutex,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::{runtime::Runtime, sync::Notify};

pub const INDEX_FILE: &str = "index.jsonl";
pub const RAW_DIR: &str = "raw";
/// Requests refused by `--enforce-scope`, one JSON object per line.
pub const BLOCKED_FILE: &str = "blocked.jsonl";
/// Locked by the process that writes to the folder, see [`FolderLock`].
pub const LOCK_FILE: &str = "proxyfor.lock";
/// A proxy that is told to stop still writes its last exchanges. A new one waits this long for it.
const LOCK_WAIT: Duration = Duration::from_secs(4);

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

/// The three things stored for an exchange, named like the extensions of the file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Part {
    Req,
    Res,
    Ws,
}

impl Part {
    pub const ALL: [Part; 3] = [Part::Req, Part::Res, Part::Ws];

    pub fn ext(self) -> &'static str {
        match self {
            Part::Req => "req",
            Part::Res => "res",
            Part::Ws => "ws",
        }
    }
}

/// How a log folder is written.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat {
    /// Keep the format a folder already has; SQLite for a new one
    #[default]
    Auto,
    /// `traffic.db`: every distinct body stored once, compressed
    Sqlite,
    /// `index.jsonl` plus `raw/` files
    Files,
}

impl LogFormat {
    /// The format to write `dir` with. A folder never holds two logs that are both in use, so
    /// `log` commands can tell which one to read from the files alone.
    fn resolve(self, dir: &Path) -> Result<LogFormat> {
        let has_db = dir.join(DB_FILE).exists();
        // An empty index counts: its proxy may not have finished an exchange yet.
        let has_index = dir.join(INDEX_FILE).exists();
        match self {
            LogFormat::Files if has_db => bail!(
                "'{}' holds a SQLite log ({DB_FILE}); use another folder for the file format",
                dir.display()
            ),
            LogFormat::Sqlite if has_index && !has_db => bail!(
                "'{}' holds a file log; convert it with `proxyfor log import` or use another folder",
                dir.display()
            ),
            LogFormat::Auto if has_index && !has_db => Ok(LogFormat::Files),
            LogFormat::Auto => Ok(LogFormat::Sqlite),
            format => Ok(format),
        }
    }
}

/// The right to write to a log folder. Two writers would give the same id to different exchanges, so
/// there is one proxy or import per folder. The system drops the lock when the process ends, however
/// it ends. `log` queries don't need it.
#[derive(Debug)]
pub struct FolderLock {
    _file: File,
}

impl FolderLock {
    pub fn take(dir: &Path, wait: Duration) -> Result<Self> {
        let path = dir.join(LOCK_FILE);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("Failed to open '{}'", path.display()))?;
        let end = Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(TryLockError::WouldBlock) => {
                    let mut pid = String::new();
                    let _ = file.read_to_string(&mut pid);
                    let pid = match pid.trim() {
                        "" => String::new(),
                        pid => format!(" (pid {pid})"),
                    };
                    bail!(
                        "Another proxyfor{pid} is writing to '{}'; stop it first or use another folder",
                        dir.display()
                    );
                }
                // Some network file systems have no locks
                Err(TryLockError::Error(err)) if err.kind() == std::io::ErrorKind::Unsupported => {
                    warn!("'{}' can't be locked: {err}", path.display());
                    break;
                }
                Err(TryLockError::Error(err)) => {
                    return Err(err).with_context(|| format!("Failed to lock '{}'", path.display()))
                }
            }
        }
        file.set_len(0)?;
        file.write_all(format!("{}\n", std::process::id()).as_bytes())?;
        Ok(Self { _file: file })
    }
}

/// A finished exchange as it is stored.
#[derive(Debug)]
pub struct Finished {
    pub entry: IndexEntry,
    pub raw_req: Option<Vec<u8>>,
    pub raw_res: Option<Vec<u8>>,
}

/// One thing to store.
#[derive(Debug)]
pub enum Record {
    Exchange(Box<Finished>),
    /// A websocket log line, with its newline.
    Ws {
        id: u64,
        line: Vec<u8>,
    },
}

impl Record {
    fn size(&self) -> usize {
        match self {
            Record::Exchange(e) => [&e.raw_req, &e.raw_res]
                .into_iter()
                .flatten()
                .map(Vec::len)
                .sum(),
            Record::Ws { line, .. } => line.len(),
        }
    }

    fn name(&self) -> String {
        match self {
            Record::Exchange(e) => format!("exchange {}", e.entry.id),
            Record::Ws { id, .. } => format!("a websocket message of exchange {id}"),
        }
    }
}

/// Work for the writer thread.
enum Job {
    /// With its size in memory.
    Exchange(Pin<Box<dyn Future<Output = Finished> + Send>>, usize),
    Ws {
        id: u64,
        line: Vec<u8>,
    },
    Stop,
}

/// Records stored in one go. More waiting work makes larger batches, which cost less per record.
const BATCH_RECORDS: usize = 256;
const BATCH_BYTES: usize = 8 * 1024 * 1024;
/// On top of the time SQLite waits for a lock itself.
const RETRY_PAUSE: Duration = Duration::from_secs(1);
/// New requests wait while more than this is queued. Traffic alone hardly gets here; a database
/// that stays locked or a full disk does.
const MAX_QUEUED: usize = 128 * 1024 * 1024;
/// Rough size of an exchange without its bodies.
const EXCHANGE_OVERHEAD: usize = 3 * 1024;

/// How much waits to be written.
#[derive(Debug, Default)]
struct Backlog {
    bytes: AtomicUsize,
    shrunk: Notify,
}

/// Writer side of the log. Shared by every connection of a running proxy. One thread does all the
/// writing, in the background, so a slow disk never delays a proxied response.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    next_id: Arc<AtomicU64>,
    backend: Arc<Backend>,
    blocked: Mutex<()>,
    queue: Sender<Job>,
    backlog: Arc<Backlog>,
    closing: Arc<AtomicBool>,
    writer: Mutex<Option<JoinHandle<usize>>>,
    /// Last field: other writers wait until the database is closed.
    _lock: Arc<FolderLock>,
}

#[derive(Debug)]
enum Backend {
    Files {
        raw_dir: PathBuf,
        index: Mutex<File>,
    },
    Db(Db),
}

impl Store {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_as(dir, LogFormat::Auto)
    }

    pub fn open_as(dir: impl AsRef<Path>, format: LogFormat) -> Result<Self> {
        Self::open_waiting(dir.as_ref(), format, LOCK_WAIT)
    }

    fn open_waiting(dir: &Path, format: LogFormat, wait: Duration) -> Result<Self> {
        let dir = dir.to_path_buf();
        fs::create_dir_all(&dir)
            .with_context(|| format!("Failed to create log dir '{}'", dir.display()))?;
        // Before anything else: the format and the next id depend on what is in the folder.
        let lock = Arc::new(FolderLock::take(&dir, wait)?);
        let raw_dir = dir.join(RAW_DIR);
        let index_path = dir.join(INDEX_FILE);
        // An imported folder can hold both formats: never reuse an id of the old one.
        let mut max_id = max_id_in_index(&index_path).max(max_id_in_raw(&raw_dir));
        let backend = if format.resolve(&dir)? == LogFormat::Files {
            fs::create_dir_all(&raw_dir)
                .with_context(|| format!("Failed to create log dir '{}'", raw_dir.display()))?;
            let index = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&index_path)
                .with_context(|| format!("Failed to open '{}'", index_path.display()))?;
            Backend::Files {
                raw_dir,
                index: Mutex::new(index),
            }
        } else {
            let db = Db::open(&dir.join(DB_FILE))?;
            max_id = max_id.max(db.max_id()?);
            Backend::Db(db)
        };
        let next_id = Arc::new(AtomicU64::new(max_id + 1));
        let backend = Arc::new(backend);
        let closing = Arc::new(AtomicBool::new(false));
        let backlog = Arc::new(Backlog::default());
        let (queue, jobs) = channel();
        let writer = Writer {
            jobs,
            runtime: tokio::runtime::Builder::new_current_thread().build()?,
            backend: backend.clone(),
            next_id: next_id.clone(),
            backlog: backlog.clone(),
            closing: closing.clone(),
            _lock: lock.clone(),
        };
        let writer = std::thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || writer.run())?;
        Ok(Self {
            dir,
            next_id,
            backend,
            blocked: Mutex::new(()),
            queue,
            backlog,
            closing,
            writer: Mutex::new(Some(writer)),
            _lock: lock,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The format in use: `Sqlite` or `Files`.
    pub fn format(&self) -> LogFormat {
        match &*self.backend {
            Backend::Files { .. } => LogFormat::Files,
            Backend::Db(_) => LogFormat::Sqlite,
        }
    }

    pub fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Store a finished exchange now.
    pub fn write(
        &self,
        entry: &IndexEntry,
        raw_req: Option<&[u8]>,
        raw_res: Option<&[u8]>,
    ) -> Result<()> {
        let record = Record::Exchange(Box::new(Finished {
            entry: entry.clone(),
            raw_req: raw_req.map(<[u8]>::to_vec),
            raw_res: raw_res.map(<[u8]>::to_vec),
        }));
        match self.backend.write(&[record], &self.next_id).pop() {
            Some(Outcome::Failed(err)) => Err(err),
            Some(Outcome::Retry(code)) => bail!("The log can't be written now ({code:?})"),
            _ => Ok(()),
        }
    }

    /// Wait until the queue has room for another exchange, which keeps memory bounded when the log
    /// can't be written for a while.
    pub async fn room(&self) {
        loop {
            // Before the check, so a change right after it is not missed
            let shrunk = self.backlog.shrunk.notified();
            if self.backlog.bytes.load(Ordering::SeqCst) < MAX_QUEUED {
                return;
            }
            shrunk.await;
        }
    }

    /// Store an exchange in the background. The future runs on the writer thread; `bodies` is how
    /// many bytes of bodies it holds until then.
    pub fn queue(&self, exchange: impl Future<Output = Finished> + Send + 'static, bodies: usize) {
        let size = bodies + EXCHANGE_OVERHEAD;
        self.backlog.bytes.fetch_add(size, Ordering::SeqCst);
        if self
            .queue
            .send(Job::Exchange(Box::pin(exchange), size))
            .is_err()
        {
            error!("Failed to write an exchange: the log is closed");
        }
    }

    /// Write everything queued so far, then stop writing. Fails when records are lost because the
    /// log is still locked or the disk still full.
    pub fn close(&self) -> Result<()> {
        self.closing.store(true, Ordering::SeqCst);
        let _ = self.queue.send(Job::Stop);
        let writer = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take();
        match writer.map(JoinHandle::join) {
            None | Some(Ok(0)) => Ok(()),
            Some(Ok(lost)) => bail!("{lost} records could not be written to the log and are lost"),
            Some(Err(_)) => bail!("The log writer crashed"),
        }
    }

    /// Append one JSON line to `blocked.jsonl`: a request refused by `--enforce-scope`.
    pub fn write_blocked(&self, entry: &serde_json::Value) -> Result<()> {
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        let _blocked = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(BLOCKED_FILE))?
            .write_all(&line)?;
        Ok(())
    }

    /// Append a line, with its newline, to the websocket message log of an exchange, in the
    /// background. An empty one starts the log: a file log has a `.ws` file for every websocket.
    pub fn queue_ws(&self, id: u64, line: Vec<u8>) {
        self.backlog.bytes.fetch_add(line.len(), Ordering::SeqCst);
        if self.queue.send(Job::Ws { id, line }).is_err() {
            error!("Failed to write a websocket message: the log is closed");
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // The last exchange to be written can hold the last reference. Then this is the writer
        // thread, which can't wait for itself; it ends because nothing can be queued any more.
        let writer = self.writer.get_mut().unwrap_or_else(|e| e.into_inner());
        let me = std::thread::current().id();
        if writer.as_ref().is_some_and(|w| w.thread().id() != me) {
            if let Err(err) = self.close() {
                error!("{err}");
            }
        }
    }
}

impl Backend {
    /// Store records and move `next_id` past the ids they got.
    fn write(&self, records: &[Record], next_id: &AtomicU64) -> Vec<Outcome> {
        match self {
            Backend::Files { raw_dir, index } => records
                .iter()
                .map(|record| match write_files(raw_dir, index, record) {
                    Ok(id) => Outcome::Stored(id),
                    Err(err) => Outcome::Failed(err),
                })
                .collect(),
            Backend::Db(db) => {
                let outcomes = db.write(records);
                for outcome in &outcomes {
                    if let Outcome::Stored(id) = outcome {
                        next_id.fetch_max(id + 1, Ordering::Relaxed);
                    }
                }
                outcomes
            }
        }
    }
}

fn write_files(raw_dir: &Path, index: &Mutex<File>, record: &Record) -> Result<u64> {
    match record {
        // Raw files first, then the index line, so the index never points at missing files.
        Record::Exchange(exchange) => {
            let Finished {
                entry,
                raw_req,
                raw_res,
            } = &**exchange;
            if let Some(data) = raw_req {
                fs::write(raw_path(raw_dir, entry.id, "req"), data)?;
            }
            if let Some(data) = raw_res {
                fs::write(raw_path(raw_dir, entry.id, "res"), data)?;
            }
            let mut line = serde_json::to_vec(entry)?;
            line.push(b'\n');
            let mut index = index.lock().unwrap_or_else(|e| e.into_inner());
            index.write_all(&line)?;
            Ok(entry.id)
        }
        Record::Ws { id, line } => {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(raw_path(raw_dir, *id, "ws"))?
                .write_all(line)?;
            Ok(*id)
        }
    }
}

/// The writer thread.
struct Writer {
    jobs: Receiver<Job>,
    runtime: Runtime,
    backend: Arc<Backend>,
    next_id: Arc<AtomicU64>,
    backlog: Arc<Backlog>,
    closing: Arc<AtomicBool>,
    /// Last field, as in [`Store`], which can be gone before the last batch is written.
    _lock: Arc<FolderLock>,
}

impl Writer {
    /// Work until the store is closed. Returns how many records were lost by giving up.
    fn run(self) -> usize {
        let mut open = true;
        while open {
            let mut next = self.jobs.recv().ok();
            open = next.is_some();
            let mut batch = vec![];
            let mut bytes = 0;
            let mut queued = 0;
            while let Some(job) = next {
                queued += match &job {
                    Job::Exchange(_, size) => *size,
                    Job::Ws { line, .. } => line.len(),
                    Job::Stop => {
                        open = false;
                        break;
                    }
                };
                if let Some(record) = self.prepare(job) {
                    bytes += record.size();
                    batch.push(record);
                }
                if batch.len() >= BATCH_RECORDS || bytes >= BATCH_BYTES {
                    break;
                }
                next = self.jobs.try_recv().ok();
            }
            let lost = self.write(batch);
            self.backlog.bytes.fetch_sub(queued, Ordering::SeqCst);
            self.backlog.shrunk.notify_waiters();
            if lost > 0 {
                let rest = self.jobs.try_iter().filter(|j| !matches!(j, Job::Stop));
                return lost + rest.count();
            }
        }
        0
    }

    fn prepare(&self, job: Job) -> Option<Record> {
        match job {
            // Decoding a hostile body may crash. That must not end the log.
            Job::Exchange(exchange, _) => {
                match catch_unwind(AssertUnwindSafe(|| self.runtime.block_on(exchange))) {
                    Ok(exchange) => Some(Record::Exchange(Box::new(exchange))),
                    Err(_) => {
                        error!("An exchange was not logged: preparing it crashed");
                        None
                    }
                }
            }
            Job::Ws { id, line } => Some(Record::Ws { id, line }),
            Job::Stop => None,
        }
    }

    /// Store a batch. While the log is locked or the disk is full, keep trying; meanwhile new
    /// records wait in the queue. Gives up only when the store is closing and a try that started
    /// after that fails too. Returns how many records were lost that way.
    fn write(&self, mut batch: Vec<Record>) -> usize {
        let mut waited = false;
        while !batch.is_empty() {
            let last_try = self.closing.load(Ordering::SeqCst);
            let outcomes = self.backend.write(&batch, &self.next_id);
            let mut reason = None;
            let mut again = vec![];
            for (record, outcome) in batch.into_iter().zip(outcomes) {
                match outcome {
                    Outcome::Stored(_) => {}
                    Outcome::Retry(code) => {
                        reason = Some(code);
                        again.push(record);
                    }
                    Outcome::Failed(err) => error!("Failed to write {}: {err:#}", record.name()),
                }
            }
            batch = again;
            match reason {
                Some(code) if last_try => {
                    error!("The log still can't be written ({code:?}): giving up");
                    return batch.len();
                }
                Some(code) => {
                    if !waited {
                        error!(
                            "The log can't be written now ({code:?}): trying again until it can"
                        );
                    }
                    waited = true;
                    std::thread::sleep(RETRY_PAUSE);
                }
                None if waited => info!("The log can be written again"),
                None => {}
            }
        }
        0
    }
}

/// Reader side of the log, for either format. Needs no running proxy.
#[derive(Debug)]
pub enum LogReader {
    Files(PathBuf),
    Db(DbReader),
}

impl LogReader {
    pub fn open(dir: &Path) -> Result<Self> {
        // A backup is one file with any name
        let db = if dir.is_file() {
            dir.to_path_buf()
        } else {
            dir.join(DB_FILE)
        };
        if db.exists() {
            return Ok(Self::Db(DbReader::open(&db)?));
        }
        if !dir.join(INDEX_FILE).exists() {
            bail!(
                "No traffic log at '{}': no {DB_FILE} or {INDEX_FILE} (is the proxy logging to this folder?)",
                dir.display()
            );
        }
        Ok(Self::Files(dir.to_path_buf()))
    }

    /// Call `f` for the exchanges in id order until it returns false. The prefilter is only a
    /// hint: `f` can still see exchanges it does not match.
    pub fn for_each(
        &self,
        prefilter: &Prefilter,
        newest_first: bool,
        f: &mut dyn FnMut(IndexEntry) -> Result<bool>,
    ) -> Result<()> {
        match self {
            Self::Db(db) => db.for_each(prefilter, newest_first, f),
            Self::Files(dir) => {
                let mut entries = read_index_file(dir)?;
                if newest_first {
                    entries.reverse();
                }
                for e in entries {
                    if !f(e)? {
                        break;
                    }
                }
                Ok(())
            }
        }
    }

    pub fn entry(&self, id: u64) -> Result<Option<IndexEntry>> {
        match self {
            Self::Db(db) => db.entry(id),
            Self::Files(dir) => Ok(read_index_file(dir)?.into_iter().find(|e| e.id == id)),
        }
    }

    /// The stored bytes of one part, `None` when there are none.
    pub fn raw(&self, id: u64, part: Part) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Db(db) => db.raw(id, part),
            Self::Files(dir) => {
                let path = raw_path(&dir.join(RAW_DIR), id, part.ext());
                match fs::read(&path) {
                    Ok(data) => Ok(Some(data)),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(err) => {
                        Err(err).with_context(|| format!("Failed to read '{}'", path.display()))
                    }
                }
            }
        }
    }

    /// Where a part is stored as a file. Always `None` for SQLite.
    pub fn file(&self, id: u64, part: Part) -> Option<PathBuf> {
        match self {
            Self::Db(_) => None,
            Self::Files(dir) => {
                Some(raw_path(&dir.join(RAW_DIR), id, part.ext())).filter(|p| p.exists())
            }
        }
    }
}

/// The newest exchange of the file log in `dir` when its SQLite log does not have it. Then a proxy
/// still wrote files after the import, and `log` commands, which read the database, miss them.
pub fn not_imported(dir: &Path) -> Option<u64> {
    let last = last_index_entry(&dir.join(INDEX_FILE))?;
    let db = dir.join(DB_FILE);
    if !db.exists() {
        return None;
    }
    let stored = DbReader::open(&db).ok()?.entry(last.id).ok()?;
    (stored.as_ref() != Some(&last)).then_some(last.id)
}

/// The last readable line, from the end of the file: an index can have hundreds of MB.
fn last_index_entry(path: &Path) -> Option<IndexEntry> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(256 * 1024)))
        .ok()?;
    let mut end = vec![];
    file.read_to_end(&mut end).ok()?;
    end.rsplit(|b| *b == b'\n')
        .find_map(|line| serde_json::from_slice(line).ok())
}

pub fn raw_path(raw_dir: &Path, id: u64, ext: &str) -> PathBuf {
    raw_dir.join(format!("{id:06}.{ext}"))
}

/// Every exchange in the log, in id order.
pub fn read_index(dir: &Path) -> Result<Vec<IndexEntry>> {
    let mut entries = vec![];
    LogReader::open(dir)?.for_each(&Prefilter::default(), false, &mut |e| {
        entries.push(e);
        Ok(true)
    })?;
    Ok(entries)
}

/// Read every parseable line of the index. A torn last line (proxy killed mid-write) is skipped.
fn read_index_file(dir: &Path) -> Result<Vec<IndexEntry>> {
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

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("proxyfor-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn write_three(store: &Store) {
        for _ in 0..3 {
            let id = store.alloc_id();
            store
                .write(&entry(id), Some(b"GET / HTTP/1.1\r\n\r\n"), None)
                .unwrap();
        }
    }

    fn ids(dir: &Path) -> Vec<u64> {
        read_index(dir).unwrap().iter().map(|v| v.id).collect()
    }

    #[test]
    fn ids_continue_after_reopen() {
        let dir = temp_dir("files");
        write_three(&Store::open_as(&dir, LogFormat::Files).unwrap());
        // a torn last line must not break reading
        let mut index = OpenOptions::new()
            .append(true)
            .open(dir.join(INDEX_FILE))
            .unwrap();
        index.write_all(b"{\"id\":9,\"ts\"").unwrap();
        // an orphan raw file (killed before the index line) must not get its id reused
        fs::write(raw_path(&dir.join(RAW_DIR), 7, "req"), b"x").unwrap();

        // a folder with a file log keeps its format
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.format(), LogFormat::Files);
        assert_eq!(store.alloc_id(), 8);
        assert_eq!(ids(&dir), vec![1, 2, 3]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ids_continue_after_reopen_sqlite() {
        let dir = temp_dir("sqlite");
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.format(), LogFormat::Sqlite);
        write_three(&store);
        // websocket messages of an exchange that never finished: its id must not be reused
        store.queue_ws(7, b"{}\n".to_vec());
        store.close().unwrap();
        drop(store);

        let store = Store::open(&dir).unwrap();
        assert_eq!(store.alloc_id(), 8);
        assert_eq!(ids(&dir), vec![1, 2, 3]);
        assert!(!dir.join(RAW_DIR).exists() && !dir.join(INDEX_FILE).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_do_not_mix() {
        let dir = temp_dir("mix-files");
        write_three(&Store::open_as(&dir, LogFormat::Files).unwrap());
        assert!(Store::open_as(&dir, LogFormat::Sqlite).is_err());
        assert!(!dir.join(DB_FILE).exists());
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("mix-sqlite");
        write_three(&Store::open_as(&dir, LogFormat::Sqlite).unwrap());
        assert!(Store::open_as(&dir, LogFormat::Files).is_err());
        assert!(!dir.join(INDEX_FILE).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two proxies on one folder would hand out the same ids.
    #[test]
    fn a_folder_has_one_writer() {
        for format in [LogFormat::Files, LogFormat::Sqlite] {
            let dir = temp_dir(&format!("lock-{format:?}"));
            let first = Store::open_as(&dir, format).unwrap();
            let second = |wait| Store::open_waiting(&dir, LogFormat::Auto, wait);
            let err = second(Duration::ZERO).unwrap_err().to_string();
            assert!(err.contains("is writing to"), "{err}");
            #[cfg(unix)] // Windows does not let anybody read a locked file
            assert!(err.contains(&std::process::id().to_string()), "{err}");
            // refused before it changed anything, and queries still work
            write_three(&first);
            assert_eq!(ids(&dir), vec![1, 2, 3]);

            // a restart: the new proxy starts while the old one is still stopping
            let old = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                drop(first);
            });
            let next = second(Duration::from_secs(10)).unwrap();
            old.join().unwrap();
            assert_eq!((next.format(), next.alloc_id()), (format, 4));
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// Where locks don't work, a taken id must still not cost an exchange.
    #[test]
    fn a_taken_id_gets_the_next_free_one() {
        let dir = temp_dir("taken");
        let a = Store::open(&dir).unwrap();
        write_three(&a);
        let b = Db::open(&dir.join(DB_FILE)).unwrap();
        for id in 1..=3 {
            let outcome = b.write(&[Record::Exchange(Box::new(finished(id)))]);
            assert!(matches!(outcome[..], [Outcome::Stored(new)] if new == id + 3));
        }
        assert_eq!(ids(&dir), vec![1, 2, 3, 4, 5, 6]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_index_is_a_file_log() {
        let dir = temp_dir("empty-index");
        drop(Store::open_as(&dir, LogFormat::Files).unwrap());
        assert_eq!(Store::open(&dir).unwrap().format(), LogFormat::Files);
        let _ = fs::remove_dir_all(&dir);
    }

    fn finished(id: u64) -> Finished {
        Finished {
            entry: entry(id),
            raw_req: Some(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
            raw_res: None,
        }
    }

    /// Lock the database the way another process would, with a short wait to keep the test short.
    fn lock_database(store: &Store) -> rusqlite::Connection {
        if let Backend::Db(db) = &*store.backend {
            db.lock().busy_timeout(Duration::from_millis(20)).unwrap();
        }
        let other = rusqlite::Connection::open(store.dir.join(DB_FILE)).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        other
    }

    #[test]
    fn a_locked_database_delays_records_but_loses_none() {
        let dir = temp_dir("locked");
        let store = Store::open(&dir).unwrap();
        let other = lock_database(&store);
        let start = std::time::Instant::now();
        for _ in 0..5 {
            let id = store.alloc_id();
            store.queue(async move { finished(id) }, 0);
        }
        store.queue_ws(3, b"{}\n".to_vec());
        // whoever hands over a record never waits for the lock
        assert!(start.elapsed() < Duration::from_millis(500));
        std::thread::sleep(Duration::from_millis(300));
        assert!(ids(&dir).is_empty());

        other.execute_batch("COMMIT").unwrap();
        store.close().unwrap();
        assert_eq!(ids(&dir), vec![1, 2, 3, 4, 5]);
        let ws = LogReader::open(&dir).unwrap().raw(3, Part::Ws).unwrap();
        assert_eq!(ws.as_deref(), Some(&b"{}\n"[..]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn new_requests_wait_while_too_much_is_queued() {
        let dir = temp_dir("backlog");
        let store = Store::open(&dir).unwrap();
        let other = lock_database(&store);
        let wait = Duration::from_millis(100);
        store.queue(async { finished(1) }, MAX_QUEUED / 2);
        assert!(tokio::time::timeout(wait, store.room()).await.is_ok());
        store.queue(async { finished(2) }, MAX_QUEUED / 2);
        assert!(tokio::time::timeout(wait, store.room()).await.is_err());

        other.execute_batch("COMMIT").unwrap();
        let wait = Duration::from_secs(10);
        assert!(tokio::time::timeout(wait, store.room()).await.is_ok());
        store.close().unwrap();
        assert_eq!(ids(&dir), vec![1, 2]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_disk_delays_records_but_loses_none() {
        let dir = temp_dir("full");
        let store = Store::open(&dir).unwrap();
        let limit = |pages: u32| {
            let Backend::Db(db) = &*store.backend else {
                unreachable!()
            };
            let set = format!("PRAGMA max_page_count={pages}");
            db.lock().query_row(&set, [], |_| Ok(())).unwrap();
        };
        limit(1);
        let mut big = finished(1);
        big.raw_res = Some([b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), noise(100_000)].concat());
        store.queue(async move { big }, 100_000);
        std::thread::sleep(Duration::from_millis(300));
        assert!(ids(&dir).is_empty());
        limit(1_000_000);
        drop(store);
        assert_eq!(ids(&dir), vec![1]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Bytes that don't compress.
    fn noise(len: usize) -> Vec<u8> {
        let mut out = vec![];
        let mut block = crate::db::hash(b"seed");
        while out.len() < len {
            out.extend_from_slice(&block);
            block = crate::db::hash(&block);
        }
        out
    }

    #[test]
    fn a_lock_that_outlasts_the_stop_is_reported() {
        let dir = temp_dir("locked-stop");
        let store = Store::open(&dir).unwrap();
        let other = lock_database(&store);
        store.queue(async { finished(1) }, 0);
        store.queue(async { finished(2) }, 0);
        let err = store.close().unwrap_err().to_string();
        assert!(err.starts_with("2 records"), "{err}");
        drop(other);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_crash_while_preparing_does_not_end_the_log() {
        let dir = temp_dir("crash");
        let store = Store::open(&dir).unwrap();
        store.queue(async { panic!("expected by the test") }, 0);
        store.queue(async { finished(2) }, 0);
        store.close().unwrap();
        assert_eq!(ids(&dir), vec![2]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn equal_bodies_are_stored_once() {
        let dir = temp_dir("dedup");
        let store = Store::open(&dir).unwrap();
        let body = "function f(){return 1}\n".repeat(20_000);
        for n in 0..50 {
            let id = store.alloc_id();
            let raw = format!("HTTP/1.1 200 OK\r\nx-request: {n}\r\n\r\n{body}");
            store.write(&entry(id), None, Some(raw.as_bytes())).unwrap();
        }
        drop(store);
        let log = LogReader::open(&dir).unwrap();
        let raw = log.raw(50, Part::Res).unwrap().unwrap();
        assert_eq!(
            raw,
            format!("HTTP/1.1 200 OK\r\nx-request: 49\r\n\r\n{body}").into_bytes()
        );
        assert_eq!(log.raw(50, Part::Req).unwrap(), None);
        assert_eq!(log.raw(51, Part::Res).unwrap(), None);
        let size = fs::metadata(dir.join(DB_FILE)).unwrap().len();
        assert!(size < body.len() as u64, "{size} bytes");
        let _ = fs::remove_dir_all(&dir);
    }
}
