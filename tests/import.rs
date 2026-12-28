//! File log to SQLite log, and getting exchanges back out.

use anyhow::Result;
use proxyfor::{
    import::import,
    query::{Filter, LogDir, SearchOptions},
    store::{read_index, IndexEntry, LogFormat, LogReader, Part, Store},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("proxyfor-import-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn entry(id: u64) -> IndexEntry {
    let (method, status) = match id % 3 {
        0 => ("POST", Some(500)),
        1 => ("GET", Some(200)),
        _ => ("GET", None),
    };
    IndexEntry {
        id,
        ts: format!("2026-01-01T00:{:02}:00.5Z", id % 60),
        ms: id.is_multiple_of(2).then_some(id),
        agent: id.is_multiple_of(4).then(|| format!("explorer-{id}")),
        method: method.into(),
        url: format!("http://a.test/p/{id}?q={id}"),
        host: "a.test".into(),
        path: format!("/p/{id}?q={id}"),
        status,
        res_mime: "text/html".into(),
        req_size: id,
        res_size: 10 * id,
        res_truncated: id.is_multiple_of(5),
        ws: id == 9,
        error: status.is_none().then(|| "refused\nbadly".into()),
        ..Default::default()
    }
}

/// Exchanges with shared, unique, empty, binary and odd bodies.
fn fill(store: &Store, count: u64) {
    let page = "<p>shared page</p>\n".repeat(300);
    for _ in 0..count {
        let id = store.alloc_id();
        let req: Vec<u8> = match id % 3 {
            0 => [
                b"POST /p HTTP/1.1\r\nhost: a.test\r\n\r\n".to_vec(),
                vec![0xff, 0x00, id as u8],
            ]
            .concat(),
            _ => format!("GET /p/{id} HTTP/1.1\r\nhost: a.test\r\nx-n: {id}\r\n\r\n").into_bytes(),
        };
        let res = match id % 3 {
            0 => format!("HTTP/1.1 500 X\r\n\r\nunique-{id}\r\n\r\nafter a blank line"),
            _ => format!("HTTP/1.1 200 OK\r\nx-id: {id}\r\n\r\n{page}"),
        };
        let e = entry(id);
        if e.ws {
            for (dir, data) in [("c2s", "ping"), ("s2c", "pong")] {
                let line = serde_json::json!({"dir": dir, "type": "text", "data": data});
                store.queue_ws(id, format!("{line}\n").into_bytes());
            }
        }
        let res = e.status.map(|_| res);
        store
            .write(&e, Some(&req), res.as_ref().map(|r| r.as_bytes()))
            .unwrap();
    }
    store.close().unwrap();
}

fn files_in(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for file in fs::read_dir(dir).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            let name = file.file_name().into_string().unwrap();
            out.insert(name, fs::read(file.path()).unwrap());
        }
    }
    out
}

/// What a proxy that knows no lock leaves in `to`.
fn copy_file_log(from: &Path, to: &Path) {
    fs::create_dir_all(to.join("raw")).unwrap();
    fs::copy(from.join("index.jsonl"), to.join("index.jsonl")).unwrap();
    for (name, data) in files_in(&from.join("raw")) {
        fs::write(to.join("raw").join(name), data).unwrap();
    }
}

/// Everything a log folder answers: entries and stored bytes.
fn contents(dir: &Path) -> Vec<(IndexEntry, Vec<Option<Vec<u8>>>)> {
    let log = LogReader::open(dir).unwrap();
    let entries = read_index(dir).unwrap().into_iter();
    entries
        .map(|e| {
            let parts = Part::ALL.map(|part| log.raw(e.id, part).unwrap());
            (e, parts.into())
        })
        .collect()
}

fn quiet(from: &Path, to: &Path) -> Result<proxyfor::import::ImportReport> {
    import(from, to, &mut |_| {})
}

#[test]
fn import_keeps_every_byte_and_every_answer() -> Result<()> {
    let (old, new) = (temp_dir("full-old"), temp_dir("full-new"));
    fill(&Store::open_as(&old, LogFormat::Files)?, 40);
    // killed mid-write: a raw file without an index line, and a torn index line
    fs::write(old.join("raw/000041.req"), b"GET /cut")?;
    fs::write(old.join("raw/.DS_Store"), b"junk")?;
    let mut index = fs::read(old.join("index.jsonl"))?;
    index.extend_from_slice(b"{\"id\":99,\"ts\"");
    fs::write(old.join("index.jsonl"), index)?;
    fs::write(old.join("blocked.jsonl"), b"{}\n")?;
    let before = (files_in(&old), files_in(&old.join("raw")));

    let report = quiet(&old, &new)?;
    assert_eq!((report.exchanges, report.exchanges_added), (40, 40));
    assert_eq!(report.files as usize, before.1.len() - 1);
    assert_eq!((report.without_entry, report.bad_lines), (1, 1));
    assert_eq!(report.ignored_files, vec![".DS_Store"]);
    assert_eq!(before, (files_in(&old), files_in(&old.join("raw"))));
    assert_eq!(fs::read(new.join("blocked.jsonl"))?, b"{}\n");
    assert!(!new.join("traffic.db.partial").exists());

    // the same index, and every raw file comes back out
    assert_eq!(read_index(&old)?, read_index(&new)?);
    let (a, b) = (LogDir::new(&old), LogDir::new(&new));
    let out = temp_dir("full-out");
    b.export(&(1..=41).collect::<Vec<_>>(), &out)?;
    let mut raw = before.1.clone();
    raw.remove(".DS_Store");
    assert_eq!(files_in(&out), raw);
    // again is fine, other content is not replaced
    b.export(&[3], &out)?;
    fs::write(out.join("000003.res"), b"edited")?;
    assert!(b.export(&[3], &out).is_err());
    assert!(b.export(&[1000], &out).is_err());
    assert_eq!(b.raw(3, Part::Req, true)?, vec![0xff, 0x00, 3]);
    assert_eq!(b.raw(3, Part::Req, true)?, a.raw(3, Part::Req, true)?);

    // the same answers from both formats
    let filter = |f: fn(&mut Filter)| {
        let mut filter = Filter::default();
        f(&mut filter);
        filter
    };
    let filters = [
        Filter::default(),
        filter(|f| f.method = Some("post".into())),
        filter(|f| f.method = Some("GET,put".into())),
        filter(|f| f.status = Some("5xx,200".into())),
        filter(|f| f.since = Some("2026-01-01T00:20:00Z".into())),
        filter(|f| f.since = Some("2026-01-01T07:20:00.5+07:00".into())),
        filter(|f| f.since = Some("2026-01-01T00:20:00.6Z".into())),
        filter(|f| f.after_id = Some(33)),
        filter(|f| f.after_id = Some(u64::MAX)),
        filter(|f| f.errors = true),
        filter(|f| f.agent = Some("explorer-*".into())),
        filter(|f| f.path = Some("/\\/p\\/1/".into())),
        filter(|f| f.param = Some("q".into())),
        filter(|f| f.host = Some("*.test".into())),
    ];
    for filter in &filters {
        for limit in [0, 1, 7, 100] {
            assert_eq!(a.list(filter, limit, true)?, b.list(filter, limit, true)?);
            assert_eq!(a.list(filter, limit, false)?, b.list(filter, limit, false)?);
        }
        assert_eq!(a.hosts(filter, false)?, b.hosts(filter, false)?);
        assert_eq!(a.endpoints(filter, true)?, b.endpoints(filter, true)?);
        for (pattern, regex) in [
            ("shared page", false),
            ("SHARED", false),
            ("unique-", false),
            ("x-id: 2", false),
            ("nowhere", false),
            ("\r\n\r\n<p>", false), // across head and body
            ("ping", false),
            ("x-id: \\d+\\s+<p>shared", true),
            ("unique-(3|9)\\b", true),
        ] {
            for limit in [2, 100] {
                let opts = SearchOptions {
                    regex,
                    limit,
                    ..Default::default()
                };
                let want = a.search(pattern, &opts, filter)?;
                assert_eq!(want, b.search(pattern, &opts, filter)?, "{pattern:?}");
            }
        }
    }
    for id in 1..=40 {
        let strip = |v: String| -> serde_json::Value {
            let mut v: serde_json::Value = serde_json::from_str(&v).unwrap();
            v.as_object_mut().unwrap().remove("files");
            v.as_object_mut().unwrap().remove("export");
            v
        };
        assert_eq!(
            strip(a.show(id, "all", 100, false)?),
            strip(b.show(id, "all", 100, false)?)
        );
        if id % 3 != 0 {
            assert_eq!(a.curl(id, None)?, b.curl(id, None)?);
        }
    }
    assert!(b.curl(3, None)?.contains("raw 3 --part req --body"));

    for dir in [old, new, out] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn import_into_the_same_folder_switches_it_over() -> Result<()> {
    let (dir, old_proxy) = (temp_dir("same"), temp_dir("same-old"));
    fill(&Store::open_as(&old_proxy, LogFormat::Files)?, 10);
    copy_file_log(&old_proxy, &dir);
    assert_eq!(quiet(&dir, &dir)?.exchanges_added, 10);
    // a proxy from before the lock was still running and logged two more
    fill(&Store::open(&old_proxy)?, 2);
    copy_file_log(&old_proxy, &dir);

    // the restarted proxy uses the database and skips the ids of the file log
    let store = Store::open(&dir)?;
    assert_eq!(store.format(), LogFormat::Sqlite);
    fill(&store, 3);
    let ids = |dir: &Path| -> Vec<u64> { read_index(dir).unwrap().iter().map(|e| e.id).collect() };
    assert_eq!(
        ids(&dir),
        [(1..=10).collect::<Vec<_>>(), vec![13, 14, 15]].concat()
    );

    // importing again adds the two and changes nothing else, but not while a proxy is writing
    let err = quiet(&dir, &dir).unwrap_err().to_string();
    assert!(err.contains("stop it first"), "{err}");
    assert_eq!(ids(&dir).len(), 13);
    drop(store);
    let report = quiet(&dir, &dir)?;
    assert_eq!((report.exchanges, report.exchanges_added), (12, 2));
    assert_eq!(ids(&dir), (1..=15).collect::<Vec<_>>());
    assert_eq!(quiet(&dir, &dir)?.exchanges_added, 0);
    fill(&Store::open(&dir)?, 1);
    assert_eq!(ids(&dir).last(), Some(&16));
    for dir in [dir, old_proxy] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn import_notices_a_copy_that_differs() -> Result<()> {
    let (old, new) = (temp_dir("diff-old"), temp_dir("diff-new"));
    fill(&Store::open_as(&old, LogFormat::Files)?, 9);
    quiet(&old, &new)?;
    for (name, part) in [
        ("000001.req", "req"),
        ("000002.res", "res"),
        ("000009.ws", "ws"),
    ] {
        let path = old.join("raw").join(name);
        let good = fs::read(&path).unwrap_or_default();
        let mut bad = good.clone();
        bad.insert(0, b'!');
        fs::write(&path, bad)?;
        let err = format!("{:#}", quiet(&old, &new).unwrap_err());
        assert!(err.contains(&format!("{part} of exchange")), "{err}");
        if good.is_empty() {
            fs::remove_file(&path)?;
        } else {
            fs::write(&path, good)?;
        }
        quiet(&old, &new)?;
    }
    for dir in [old, new] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn import_refuses_to_mix_two_logs() -> Result<()> {
    let (old, new) = (temp_dir("mix-old"), temp_dir("mix-new"));
    fill(&Store::open_as(&old, LogFormat::Files)?, 3);
    let store = Store::open_as(&new, LogFormat::Sqlite)?;
    let id = store.alloc_id();
    let mut other = entry(id);
    other.url = "http://other.test/".into();
    store.write(&other, Some(b"GET / HTTP/1.1\r\n\r\n"), None)?;
    drop(store);
    let err = quiet(&old, &new).unwrap_err().to_string();
    assert!(err.contains("different exchange 1"), "{err}");
    assert_eq!(read_index(&new)?, vec![other]);

    // a duplicate id would lose an exchange: nothing usable may be left behind
    let index = fs::read_to_string(old.join("index.jsonl"))?;
    fs::write(old.join("index.jsonl"), index.repeat(2))?;
    let empty = temp_dir("mix-empty");
    assert!(quiet(&old, &empty).is_err());
    assert!(!empty.join("traffic.db").exists());
    for dir in [old, new, empty] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn backup_while_the_proxy_is_writing() -> Result<()> {
    let dir = temp_dir("backup");
    let copy = temp_dir("backup-copy");
    fs::create_dir_all(&copy)?;
    let store = Store::open(&dir)?;
    fill(&store, 30);
    std::thread::scope(|scope| -> Result<()> {
        let writer = scope.spawn(|| fill(&store, 100));
        LogDir::new(&dir).backup(&copy.join("traffic.db"))?;
        writer.join().unwrap();
        Ok(())
    })?;
    let saved = read_index(&copy)?;
    assert!(saved.len() >= 30);
    assert_eq!(saved[..], read_index(&dir)?[..saved.len()]);
    let (a, b) = (LogReader::open(&dir)?, LogReader::open(&copy)?);
    for e in &saved {
        for part in Part::ALL {
            assert_eq!(a.raw(e.id, part)?, b.raw(e.id, part)?);
        }
    }
    assert!(LogDir::new(&dir).backup(&copy.join("traffic.db")).is_err());
    for dir in [dir, copy] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

/// Raw files without an index line say nothing about their exchange: they must not replace the
/// bytes of another one.
#[test]
fn import_never_changes_a_stored_exchange() -> Result<()> {
    let (old, new) = (temp_dir("keep-old"), temp_dir("keep-new"));
    fill(&Store::open(&new)?, 3);
    let before = contents(&new);
    let files = Store::open_as(&old, LogFormat::Files)?;
    for _ in 0..3 {
        files.alloc_id();
    }
    fill(&files, 1);
    fs::write(old.join("raw/000002.res"), b"HTTP/1.1 500 X\r\n\r\nother")?;
    let err = quiet(&old, &new).unwrap_err().to_string();
    assert!(err.contains("different exchange 2"), "{err}");
    assert_eq!(contents(&new), before);

    // an import that fails after it has started to write takes everything back
    fs::remove_file(old.join("raw/000002.res"))?;
    fs::create_dir(old.join("raw/000004.ws"))?;
    assert!(quiet(&old, &new).is_err());
    assert_eq!(contents(&new), before);

    fs::remove_dir(old.join("raw/000004.ws"))?;
    assert_eq!(quiet(&old, &new)?.exchanges_added, 1);
    assert_eq!(contents(&new)[..3], before);
    for dir in [old, new] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn import_again_completes_what_was_still_open() -> Result<()> {
    let dir = temp_dir("open");
    let files = Store::open_as(&dir, LogFormat::Files)?;
    fill(&files, 9); // 9 has websocket messages
    drop(files);
    let raw = |name: &str| dir.join("raw").join(name);
    // the request of 10 was written, its response and index line were not
    fs::write(raw("000010.req"), b"GET / HTTP/1.1\r\n\r\n")?;
    assert_eq!(quiet(&dir, &dir)?.without_entry, 1);

    let ws = [
        fs::read(raw("000009.ws"))?,
        b"{\"data\":\"later\"}\n".to_vec(),
    ]
    .concat();
    fs::write(raw("000009.ws"), &ws)?;
    fs::write(raw("000010.res"), b"HTTP/1.1 200 OK\r\n\r\nlate")?;
    let mut index = fs::read_to_string(dir.join("index.jsonl"))?;
    index += &format!("{}\n", serde_json::to_string(&entry(10))?);
    fs::write(dir.join("index.jsonl"), index)?;
    let report = quiet(&dir, &dir)?;
    assert_eq!((report.exchanges, report.exchanges_added), (10, 1));
    assert_eq!(report.files, files_in(&dir.join("raw")).len() as u64);
    let log = LogReader::open(&dir)?;
    assert_eq!(log.raw(9, Part::Ws)?, Some(ws));
    assert_eq!(
        log.raw(10, Part::Res)?.unwrap(),
        b"HTTP/1.1 200 OK\r\n\r\nlate"
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn import_refuses_a_target_it_would_damage() -> Result<()> {
    let (old, new) = (temp_dir("refuse-old"), temp_dir("refuse-new"));
    fill(&Store::open_as(&old, LogFormat::Files)?, 3);

    // a file log of the target would disappear behind the database
    let own = Store::open_as(&new, LogFormat::Files)?;
    fill(&own, 2);
    drop(own);
    let err = quiet(&old, &new).unwrap_err().to_string();
    assert!(err.contains("another file log"), "{err}");
    assert_eq!(read_index(&new)?.len(), 2);
    fs::remove_dir_all(&new)?;

    // SQLite would replay the rest of a deleted database over the new one
    fs::create_dir_all(&new)?;
    fs::write(new.join("traffic.db-wal"), b"old")?;
    let err = quiet(&old, &new).unwrap_err().to_string();
    assert!(err.contains("left over"), "{err}");
    fs::remove_file(new.join("traffic.db-wal"))?;

    // what SQLite or this version can't hold
    let index = fs::read_to_string(old.join("index.jsonl"))?;
    for (from, to, want) in [
        ("\"id\":3", "\"id\":18446744073709551610", "too large"),
        ("\"id\":3", "\"id\":3,\"new\":\"x\"", "field 'new'"),
    ] {
        fs::write(old.join("index.jsonl"), index.replace(from, to))?;
        let err = quiet(&old, &new).unwrap_err().to_string();
        assert!(err.contains(want), "{err}");
    }
    assert!(!new.join("traffic.db").exists() && !new.join("traffic.db.partial").exists());

    // with all that out of the way it works, and a blocked.jsonl of the target stays
    fs::write(old.join("index.jsonl"), index)?;
    fs::write(old.join("blocked.jsonl"), b"{}\n")?;
    fs::write(new.join("blocked.jsonl"), b"{\"own\":1}\n")?;
    assert!(quiet(&old, &new)?.blocked_differs);
    assert_eq!(fs::read(new.join("blocked.jsonl"))?, b"{\"own\":1}\n");
    assert_eq!(contents(&new), contents(&old));
    for dir in [old, new] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

#[test]
fn export_reports_a_file_it_cannot_read() -> Result<()> {
    let (dir, out) = (temp_dir("unreadable"), temp_dir("unreadable-out"));
    fill(&Store::open_as(&dir, LogFormat::Files)?, 1);
    fs::remove_file(dir.join("raw/000001.res"))?;
    fs::create_dir(dir.join("raw/000001.res"))?;
    assert!(LogDir::new(&dir).export(&[1], &out).is_err());
    for dir in [dir, out] {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}
