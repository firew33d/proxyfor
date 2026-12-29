//! SQLite traffic log: every distinct body is stored once, compressed.
//!
//! ```text
//! <log-dir>/traffic.db
//!   exchange   one row per exchange, the same fields as a line of index.jsonl
//!   raw        head of the request and the response (up to and including the blank line),
//!              each with the id of its body
//!   body       distinct bodies, keyed by SHA-256, zstd-compressed when that is smaller
//!   ws         websocket messages, one JSON line per row
//! ```
//!
//! `head + body` is byte for byte what the file format keeps in `raw/<id>.req` and `raw/<id>.res`.
//! The database runs in WAL mode, so queries work while a proxy is writing.

use crate::store::{Finished, IndexEntry, Part, Record};

use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{
    params, params_from_iter, types::Value, Connection, ErrorCode, OpenFlags, OptionalExtension,
    Row, TransactionBehavior,
};
use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::Duration,
};

pub const DB_FILE: &str = "traffic.db";
const SCHEMA_VERSION: i64 = 1;
const ZSTD_LEVEL: i32 = 3;
const CODEC_PLAIN: i64 = 0;
const CODEC_ZSTD: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE exchange(
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  ms INTEGER,
  agent TEXT,
  method TEXT NOT NULL,
  url TEXT NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER,
  req_mime TEXT NOT NULL,
  res_mime TEXT NOT NULL,
  req_size INTEGER NOT NULL,
  res_size INTEGER NOT NULL,
  req_truncated INTEGER NOT NULL,
  res_truncated INTEGER NOT NULL,
  res_skipped TEXT,
  ws INTEGER NOT NULL,
  error TEXT
);
CREATE TABLE raw(
  id INTEGER PRIMARY KEY,
  req_head BLOB,
  req_body INTEGER REFERENCES body(id),
  res_head BLOB,
  res_body INTEGER REFERENCES body(id)
);
CREATE TABLE body(
  id INTEGER PRIMARY KEY,
  hash BLOB NOT NULL UNIQUE,
  size INTEGER NOT NULL,
  codec INTEGER NOT NULL,
  data BLOB NOT NULL
);
CREATE TABLE ws(
  seq INTEGER PRIMARY KEY,
  id INTEGER NOT NULL,
  line BLOB NOT NULL
);
CREATE INDEX ws_id ON ws(id);
";

const COLUMNS: &str = "id, ts, ms, agent, method, url, host, path, status, req_mime, res_mime, \
     req_size, res_size, req_truncated, res_truncated, res_skipped, ws, error";

pub type Hash = [u8; 32];

pub fn hash(data: &[u8]) -> Hash {
    let mut out = [0; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
    out
}

/// Split a raw message after its blank line. Without one, everything is head.
pub fn split_message(data: &[u8]) -> (&[u8], &[u8]) {
    match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => data.split_at(i + 4),
        None => (data, &[]),
    }
}

/// A body as it goes into the `body` table.
pub struct PackedBody {
    size: usize,
    codec: i64,
    data: Vec<u8>,
}

impl PackedBody {
    pub fn new(body: &[u8]) -> Result<Self> {
        let packed = zstd::bulk::compress(body, ZSTD_LEVEL)?;
        let (codec, data) = if packed.len() < body.len() {
            (CODEC_ZSTD, packed)
        } else {
            (CODEC_PLAIN, body.to_vec())
        };
        Ok(Self {
            size: body.len(),
            codec,
            data,
        })
    }
}

fn unpack(size: i64, codec: i64, data: Vec<u8>) -> Result<Vec<u8>> {
    let size = usize::try_from(size).context("Damaged body: bad size")?;
    let out = match codec {
        CODEC_PLAIN => data,
        CODEC_ZSTD => {
            // A damaged size must be an error, not a crash
            let mut out = vec![];
            out.try_reserve_exact(size)
                .context("Damaged body: bad size")?;
            zstd::bulk::Decompressor::new()?
                .decompress_to_buffer(&data, &mut out)
                .context("Damaged body")?;
            out
        }
        other => bail!("Unknown body codec {other} (written by a newer proxyfor?)"),
    };
    if out.len() != size {
        bail!("Damaged body: {} bytes instead of {size}", out.len());
    }
    Ok(out)
}

/// One side of an exchange, ready to insert. `packed` is set when the body may not be stored yet.
pub struct Message<'a> {
    pub head: Cow<'a, [u8]>,
    pub body: Option<Hash>,
    pub packed: Option<PackedBody>,
}

impl<'a> Message<'a> {
    /// Hash the body, and compress it only when `known` says it is not stored yet.
    pub fn new(data: &'a [u8], known: impl Fn(&Hash) -> Result<bool>) -> Result<Self> {
        let (head, body) = split_message(data);
        let (body, packed) = if body.is_empty() {
            (None, None)
        } else {
            let hash = hash(body);
            let packed = if known(&hash)? {
                None
            } else {
                Some(PackedBody::new(body)?)
            };
            (Some(hash), packed)
        };
        Ok(Self {
            head: Cow::Borrowed(head),
            body,
            packed,
        })
    }

    pub fn into_owned(self) -> Message<'static> {
        Message {
            head: Cow::Owned(self.head.into_owned()),
            body: self.body,
            packed: self.packed,
        }
    }
}

/// What happened to a record.
#[derive(Debug)]
pub enum Outcome {
    /// Stored under this id.
    Stored(u64),
    /// Not stored, for a reason that can pass: the database is locked or the disk is full.
    Retry(ErrorCode),
    Failed(anyhow::Error),
}

fn passing(err: &anyhow::Error) -> Option<ErrorCode> {
    err.downcast_ref::<rusqlite::Error>()?
        .sqlite_error_code()
        .filter(|code| {
            matches!(
                code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked | ErrorCode::DiskFull
            )
        })
}

/// Writer side. Shared by every connection of a running proxy.
#[derive(Debug)]
pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    /// Open the database, creating it when it does not exist yet.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("Failed to open '{}'", path.display()))?;
        conn.busy_timeout(Duration::from_secs(10))?;
        // WAL lets `log` commands read while the proxy writes. With NORMAL, every committed exchange
        // survives a killed proxy; a power cut can lose the last ones but does not damage the
        // database.
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.execute_batch(
            "PRAGMA synchronous=NORMAL;
             PRAGMA checkpoint_fullfsync=ON;",
        )?;
        conn.query_row("PRAGMA journal_size_limit=16777216", [], |_| Ok(()))?;
        Self::init(conn, path)
    }

    /// Open a database nobody else uses yet, for a bulk import: no journal overhead, and the
    /// caller syncs the file once at the end.
    pub(crate) fn open_bulk(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("Failed to create '{}'", path.display()))?;
        conn.query_row("PRAGMA journal_mode=DELETE", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA synchronous=OFF;")?;
        Self::init(conn, path)
    }

    fn init(mut conn: Connection, path: &Path) -> Result<Self> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if check_version(&tx, path)? == 0 {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// The connection as a reader that also sees what it has not committed yet.
    pub(crate) fn into_reader(self) -> DbReader {
        DbReader {
            conn: self.conn.into_inner().unwrap_or_else(|e| e.into_inner()),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Highest id used by any table, 0 when empty.
    pub fn max_id(&self) -> Result<u64> {
        max_id(&self.lock())
    }

    /// Store records in one transaction. When that fails, each one gets its own, so a record that
    /// can't be stored does not take the others with it.
    pub fn write(&self, records: &[Record]) -> Vec<Outcome> {
        match self.write_all(records) {
            Ok(ids) => ids.into_iter().map(Outcome::Stored).collect(),
            Err(err) => match passing(&err) {
                Some(code) => records.iter().map(|_| Outcome::Retry(code)).collect(),
                None if records.len() == 1 => vec![Outcome::Failed(err)],
                None => records.chunks(1).flat_map(|r| self.write(r)).collect(),
            },
        }
    }

    fn write_all(&self, records: &[Record]) -> Result<Vec<u64>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids = records
            .iter()
            .map(|record| match record {
                Record::Exchange(exchange) => write_exchange(&tx, exchange),
                Record::Ws { id, line } if line.is_empty() => Ok(*id),
                Record::Ws { id, line } => insert_ws(&tx, *id, line).map(|_| *id),
            })
            .collect::<Result<_>>()?;
        tx.commit()?;
        Ok(ids)
    }
}

/// Store a finished exchange and return its id. That is `entry.id`, unless another process already
/// used it: then the exchange gets the next free id instead of being lost.
fn write_exchange(conn: &Connection, exchange: &Finished) -> Result<u64> {
    let known = |hash: &Hash| Ok(body_id(conn, hash)?.is_some());
    let pack = |raw: &'_ Option<Vec<u8>>| {
        raw.as_deref()
            .map(|d| Message::new(d, known).map(Message::into_owned))
            .transpose()
    };
    let (req, res) = (pack(&exchange.raw_req)?, pack(&exchange.raw_res)?);
    let entry = &exchange.entry;
    let taken = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM exchange WHERE id=?1)
                 OR EXISTS(SELECT 1 FROM raw WHERE id=?1)",
        )?
        .query_row([entry.id as i64], |r| r.get::<_, bool>(0))?;
    let id = if taken { max_id(conn)? + 1 } else { entry.id };
    insert_raw(conn, id, req.as_ref(), res.as_ref())?;
    insert_entry(conn, id, entry)?;
    Ok(id)
}

fn check_version(conn: &Connection, path: &Path) -> Result<i64> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        bail!(
            "'{}' was written by a newer proxyfor (format {version}, this one knows {SCHEMA_VERSION})",
            path.display()
        );
    }
    Ok(version)
}

fn max_id(conn: &Connection) -> Result<u64> {
    let id: i64 = conn
        .prepare_cached(
            "SELECT max(ifnull((SELECT max(id) FROM exchange), 0),
                        ifnull((SELECT max(id) FROM raw), 0),
                        ifnull((SELECT max(id) FROM ws), 0))",
        )?
        .query_row([], |r| r.get(0))?;
    Ok(id as u64)
}

fn body_id(conn: &Connection, hash: &Hash) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached("SELECT id FROM body WHERE hash=?1")?
        .query_row([&hash[..]], |r| r.get(0))
        .optional()?)
}

/// The id of a message's body, storing the body first if needed.
fn store_body(conn: &Connection, message: Option<&Message>) -> Result<Option<i64>> {
    let Some((message, hash)) = message.and_then(|m| m.body.as_ref().map(|h| (m, h))) else {
        return Ok(None);
    };
    if let Some(body) = &message.packed {
        conn.prepare_cached(
            "INSERT INTO body(hash, size, codec, data) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(hash) DO NOTHING",
        )?
        .execute(params![&hash[..], body.size as i64, body.codec, body.data])?;
    }
    match body_id(conn, hash)? {
        Some(id) => Ok(Some(id)),
        None => bail!("A body is missing from the database"),
    }
}

/// Insert the raw request and response of an exchange. Fails when the id has some already.
pub(crate) fn insert_raw(
    conn: &Connection,
    id: u64,
    req: Option<&Message>,
    res: Option<&Message>,
) -> Result<()> {
    let req_body = store_body(conn, req)?;
    let res_body = store_body(conn, res)?;
    conn.prepare_cached(
        "INSERT INTO raw(id, req_head, req_body, res_head, res_body)
         VALUES(?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![
        id as i64,
        req.map(|m| &m.head[..]),
        req_body,
        res.map(|m| &m.head[..]),
        res_body
    ])?;
    Ok(())
}

pub(crate) fn insert_entry(conn: &Connection, id: u64, e: &IndexEntry) -> Result<()> {
    conn.prepare_cached(&format!(
        "INSERT INTO exchange({COLUMNS})
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)"
    ))?
    .execute(params![
        id as i64,
        e.ts,
        e.ms.map(|v| v as i64),
        e.agent,
        e.method,
        e.url,
        e.host,
        e.path,
        e.status,
        e.req_mime,
        e.res_mime,
        e.req_size as i64,
        e.res_size as i64,
        e.req_truncated,
        e.res_truncated,
        e.res_skipped,
        e.ws,
        e.error,
    ])?;
    Ok(())
}

pub(crate) fn insert_ws(conn: &Connection, id: u64, line: &[u8]) -> Result<()> {
    conn.prepare_cached("INSERT INTO ws(id, line) VALUES(?1, ?2)")?
        .execute(params![id as i64, line])?;
    Ok(())
}

fn entry_from_row(r: &Row) -> rusqlite::Result<IndexEntry> {
    Ok(IndexEntry {
        id: r.get::<_, i64>(0)? as u64,
        ts: r.get(1)?,
        ms: r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
        agent: r.get(3)?,
        method: r.get(4)?,
        url: r.get(5)?,
        host: r.get(6)?,
        path: r.get(7)?,
        status: r.get(8)?,
        req_mime: r.get(9)?,
        res_mime: r.get(10)?,
        req_size: r.get::<_, i64>(11)? as u64,
        res_size: r.get::<_, i64>(12)? as u64,
        req_truncated: r.get(13)?,
        res_truncated: r.get(14)?,
        res_skipped: r.get(15)?,
        ws: r.get(16)?,
        error: r.get(17)?,
    })
}

/// Conditions SQLite can use to skip rows early. They only have to let every matching row through;
/// the caller still applies the exact filter.
#[derive(Debug, Default)]
pub struct Prefilter {
    pub after_id: Option<u64>,
    /// `YYYY-MM-DDTHH:MM:SS`, UTC.
    pub since: Option<String>,
    /// Lower case.
    pub methods: Vec<String>,
    pub statuses: Vec<(u16, u16)>,
    pub errors: bool,
}

impl Prefilter {
    fn to_sql(&self) -> (String, Vec<Value>) {
        let mut conditions: Vec<String> = vec![];
        let mut values: Vec<Value> = vec![];
        if let Some(id) = self.after_id {
            conditions.push("id > ?".into());
            values.push(i64::try_from(id).unwrap_or(i64::MAX).into());
        }
        if let Some(since) = &self.since {
            // Text order is time order for UTC times only; let anything else through.
            conditions.push("(ts >= ? OR ts NOT LIKE '%Z')".into());
            values.push(since.clone().into());
        }
        if !self.methods.is_empty() {
            let marks = vec!["?"; self.methods.len()].join(", ");
            conditions.push(format!("lower(method) IN ({marks})"));
            values.extend(self.methods.iter().map(|m| Value::from(m.clone())));
        }
        if !self.statuses.is_empty() {
            let ranges = vec!["status BETWEEN ? AND ?"; self.statuses.len()].join(" OR ");
            conditions.push(format!("({ranges})"));
            for (lo, hi) in &self.statuses {
                values.push(i64::from(*lo).into());
                values.push(i64::from(*hi).into());
            }
        }
        if self.errors {
            conditions.push("error IS NOT NULL".into());
        }
        let sql = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };
        (sql, values)
    }
}

/// Reader side, for the `log` commands. Never changes the log.
#[derive(Debug)]
pub struct DbReader {
    pub(crate) conn: Connection,
}

impl DbReader {
    pub fn open(path: &Path) -> Result<Self> {
        let open = |target: PathBuf, flags: OpenFlags| -> Result<Self> {
            let conn =
                Connection::open_with_flags(target, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
            conn.busy_timeout(Duration::from_secs(10))?;
            check_version(&conn, path)?;
            Ok(Self { conn })
        };
        let ret = open(path.to_path_buf(), OpenFlags::SQLITE_OPEN_READ_ONLY).or_else(|err| {
            // A WAL database needs its helper files next to it. In a folder we can't write to, read
            // the database on its own, provided no exchanges are still waiting in the WAL file.
            let cannot_open = err
                .downcast_ref::<rusqlite::Error>()
                .and_then(|e| e.sqlite_error_code())
                .is_some_and(|c| matches!(c, ErrorCode::CannotOpen | ErrorCode::ReadOnly));
            let mut wal = path.as_os_str().to_owned();
            wal.push("-wal");
            let wal_is_empty = std::fs::metadata(&wal).map_or(true, |m| m.len() == 0);
            if !(cannot_open && wal_is_empty && path.exists()) {
                return Err(err);
            }
            let name = path
                .to_string_lossy()
                .replace('%', "%25")
                .replace('?', "%3f")
                .replace('#', "%23");
            open(
                format!("file:{name}?immutable=1").into(),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
        });
        ret.with_context(|| format!("Failed to open '{}'", path.display()))
    }

    /// Call `f` for every row the prefilter lets through, in id order, until it returns false.
    pub fn for_each(
        &self,
        prefilter: &Prefilter,
        newest_first: bool,
        f: &mut dyn FnMut(IndexEntry) -> Result<bool>,
    ) -> Result<()> {
        let (conditions, values) = prefilter.to_sql();
        let order = if newest_first { "DESC" } else { "ASC" };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM exchange{conditions} ORDER BY id {order}"
        ))?;
        let mut rows = stmt.query(params_from_iter(values))?;
        while let Some(row) = rows.next()? {
            if !f(entry_from_row(row)?)? {
                break;
            }
        }
        Ok(())
    }

    pub fn entry(&self, id: u64) -> Result<Option<IndexEntry>> {
        let Ok(id) = i64::try_from(id) else {
            return Ok(None);
        };
        Ok(self
            .conn
            .prepare_cached(&format!("SELECT {COLUMNS} FROM exchange WHERE id=?1"))?
            .query_row([id], entry_from_row)
            .optional()?)
    }

    /// Head and body id of one side of an exchange, `None` when that side was not stored.
    pub fn head(&self, id: u64, part: Part) -> Result<Option<(Vec<u8>, Option<i64>)>> {
        let sql = match part {
            Part::Req => "SELECT req_head, req_body FROM raw WHERE id=?1",
            Part::Res => "SELECT res_head, res_body FROM raw WHERE id=?1",
            Part::Ws => return Ok(None),
        };
        let Ok(id) = i64::try_from(id) else {
            return Ok(None);
        };
        let row = self
            .conn
            .prepare_cached(sql)?
            .query_row([id], |r| {
                Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .optional()?;
        Ok(row.and_then(|(head, body)| head.map(|h| (h, body))))
    }

    pub fn body(&self, body_id: i64) -> Result<Vec<u8>> {
        let (size, codec, data) = self
            .conn
            .prepare_cached("SELECT size, codec, data FROM body WHERE id=?1")?
            .query_row([body_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?
            .ok_or_else(|| anyhow!("Body {body_id} is missing from the database"))?;
        unpack(size, codec, data)
    }

    /// Whether anything is stored for this part, without reading its body.
    pub(crate) fn has(&self, id: u64, part: Part) -> Result<bool> {
        let Ok(id) = i64::try_from(id) else {
            return Ok(false);
        };
        let sql = match part {
            Part::Req => "SELECT 1 FROM raw WHERE id=?1 AND req_head IS NOT NULL",
            Part::Res => "SELECT 1 FROM raw WHERE id=?1 AND res_head IS NOT NULL",
            Part::Ws => "SELECT 1 FROM ws WHERE id=?1",
        };
        Ok(self.conn.prepare_cached(sql)?.exists([id])?)
    }

    pub(crate) fn body_hash(&self, body_id: i64) -> Result<Hash> {
        Ok(self
            .conn
            .prepare_cached("SELECT hash FROM body WHERE id=?1")?
            .query_row([body_id], |r| r.get(0))?)
    }

    pub(crate) fn max_body_id(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT ifnull(max(id), 0) FROM body", [], |r| r.get(0))?)
    }

    /// The stored bytes of one part: what the file format keeps in `raw/<id>.<part>`.
    pub fn raw(&self, id: u64, part: Part) -> Result<Option<Vec<u8>>> {
        if part == Part::Ws {
            return self.ws(id);
        }
        let Some((mut data, body)) = self.head(id, part)? else {
            return Ok(None);
        };
        if let Some(body) = body {
            data.extend_from_slice(&self.body(body)?);
        }
        Ok(Some(data))
    }

    fn ws(&self, id: u64) -> Result<Option<Vec<u8>>> {
        let Ok(id) = i64::try_from(id) else {
            return Ok(None);
        };
        let mut stmt = self
            .conn
            .prepare_cached("SELECT line FROM ws WHERE id=?1 ORDER BY seq")?;
        let mut rows = stmt.query([id])?;
        let mut out: Option<Vec<u8>> = None;
        while let Some(row) = rows.next()? {
            out.get_or_insert_with(Vec::new)
                .extend_from_slice(row.get_ref(0)?.as_blob()?);
        }
        Ok(out)
    }

    /// Write a consistent, compact copy, also while a proxy is writing to this log.
    pub fn backup(&self, to: &Path) -> Result<()> {
        if to.exists() {
            bail!("'{}' already exists", to.display());
        }
        let name = to
            .to_str()
            .ok_or_else(|| anyhow!("'{}' is not valid UTF-8", to.display()))?;
        self.conn
            .execute("VACUUM INTO ?1", [name])
            .with_context(|| format!("Failed to write '{}'", to.display()))?;
        // Windows can only sync a file that is open for writing.
        std::fs::File::options().write(true).open(to)?.sync_all()?;
        let copy = Self::open(to)?;
        let check: String = copy
            .conn
            .query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        if check != "ok" {
            bail!("The copy '{}' is damaged: {check}", to.display());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_split_after_the_blank_line() {
        let (head, body) = split_message(b"HTTP/1.1 200 OK\r\na: b\r\n\r\nbody\r\n\r\nmore");
        assert_eq!(head, b"HTTP/1.1 200 OK\r\na: b\r\n\r\n");
        assert_eq!(body, b"body\r\n\r\nmore");
        assert_eq!(split_message(b"no end"), (&b"no end"[..], &b""[..]));
    }

    #[test]
    fn bodies_survive_packing() {
        for body in [b"x".to_vec(), vec![7; 100_000], (0..=255).collect()] {
            let packed = PackedBody::new(&body).unwrap();
            assert!(packed.data.len() <= body.len());
            let size = packed.size as i64;
            assert_eq!(unpack(size, packed.codec, packed.data).unwrap(), body);
        }
        assert!(unpack(3, CODEC_PLAIN, b"xx".to_vec()).is_err());
        assert!(unpack(3, CODEC_ZSTD, b"not zstd".to_vec()).is_err());
        let packed = PackedBody::new(&[7; 1000]).unwrap();
        for size in [-1, 999, 1001, i64::MAX] {
            assert!(unpack(size, CODEC_ZSTD, packed.data.clone()).is_err());
        }
    }
}
