//! What a shell sees: exit codes, stdout and stderr of `proxyfor log`.

use proxyfor::store::{IndexEntry, LogFormat, Store};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("proxyfor-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proxyfor"));
    command.args(["log", "-d"]).arg(dir).args(args);
    command
}

fn run(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = command(dir, args).output().unwrap();
    let text = |v: Vec<u8>| String::from_utf8(v).unwrap();
    (status.success(), text(stdout), text(stderr))
}

fn write(store: &Store, change: impl Fn(&mut IndexEntry), body: &str) -> u64 {
    let id = store.alloc_id();
    let mut entry = IndexEntry {
        id,
        ts: "2026-01-01T00:00:00Z".into(),
        method: "GET".into(),
        url: format!("http://a.test/{id}"),
        host: "a.test".into(),
        path: format!("/{id}"),
        status: Some(200),
        ..Default::default()
    };
    change(&mut entry);
    let res = format!("HTTP/1.1 200 OK\r\n\r\n{body}");
    store
        .write(
            &entry,
            Some(b"GET / HTTP/1.1\r\n\r\n"),
            Some(res.as_bytes()),
        )
        .unwrap();
    id
}

#[test]
fn a_file_log_that_goes_on_after_the_import_is_noticed() {
    let dir = temp_dir("stale");
    let old_proxy = temp_dir("stale-old");
    write(
        &Store::open_as(&old_proxy, LogFormat::Files).unwrap(),
        |_| {},
        "one",
    );
    // An old proxy knows no lock and just goes on
    let copy_log = || {
        fs::create_dir_all(dir.join("raw")).unwrap();
        for name in ["index.jsonl", "raw/000001.res", "raw/000002.res"] {
            let _ = fs::copy(old_proxy.join(name), dir.join(name));
        }
    };
    copy_log();
    let from = dir.to_str().unwrap();
    assert!(run(&dir, &["import", "--from", from]).0);
    assert_eq!(run(&dir, &["list"]).2, "");

    write(&Store::open(&old_proxy).unwrap(), |_| {}, "two");
    copy_log();
    let (ok, out, err) = run(&dir, &["list"]);
    assert!(ok && out.lines().count() == 1);
    assert!(
        err.contains("newest: id 2") && err.contains("import --from"),
        "{err}"
    );
    assert!(run(&dir, &["import", "--from", from]).0);
    assert_eq!(run(&dir, &["list"]).2, "");

    // the database goes on alone
    write(&Store::open(&dir).unwrap(), |_| {}, "three");
    let (_, out, err) = run(&dir, &["list"]);
    assert_eq!((out.lines().count(), err.as_str()), (3, ""));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&old_proxy);
}

#[test]
fn a_reader_that_stops_early_is_no_error() {
    let dir = temp_dir("pipe");
    let id = write(&Store::open(&dir).unwrap(), |_| {}, &"x".repeat(2_000_000));
    let id = id.to_string();
    for args in [
        vec!["raw", id.as_str(), "--part", "res"],
        vec!["show", id.as_str(), "--full"],
    ] {
        let mut child = command(&dir, &args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut start = [0; 10];
        child.stdout.take().unwrap().read_exact(&mut start).unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && err.is_empty(), "{args:?}: {err}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_bytes_are_mentioned() {
    for format in [LogFormat::Sqlite, LogFormat::Files] {
        let dir = temp_dir(&format!("gaps-{format:?}"));
        let store = Store::open_as(&dir, format).unwrap();
        write(&store, |e| e.res_truncated = true, "cut");
        write(&store, |e| e.res_skipped = Some("media".into()), "");
        write(&store, |_| {}, "whole");
        let raw = |id: &str, part: &str| run(&dir, &["raw", id, "--part", part, "--body"]);
        let (ok, out, err) = raw("1", "res");
        assert!(ok && out == "cut" && err.contains("body is cut"), "{err}");
        assert!(raw("2", "res").2.contains("not stored (media"));
        assert_eq!(raw("1", "req").2, "");
        assert_eq!(raw("3", "res"), (true, "whole".into(), "".into()));
        let to = dir.join("out");
        let (ok, out, err) = run(&dir, &["export", "1", "2", "3", "-o", to.to_str().unwrap()]);
        assert!(
            ok && out.lines().count() == 6 && err.lines().count() == 2,
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn mistakes_and_limits_are_said() {
    let dir = temp_dir("said");
    let (ok, _, err) = run(&dir, &["list"]);
    assert!(
        !ok && err.contains("No traffic log at") && err.contains("traffic.db"),
        "{err}"
    );
    let store = Store::open(&dir).unwrap();
    for _ in 0..3 {
        write(&store, |_| {}, "same");
    }
    let (ok, out, err) = run(&dir, &["show", "1", "--part", "response"]);
    assert!(
        !ok && out.is_empty() && err.contains("Invalid --part"),
        "{err}"
    );
    let (_, out, err) = run(&dir, &["search", "same", "-n", "2"]);
    assert!(
        out.lines().count() == 2 && err.contains("not searched"),
        "{err}"
    );
    assert_eq!(run(&dir, &["search", "same", "-n", "3"]).2, "");

    // a backup can be read under any name
    let copy = dir.join("copy.db");
    assert!(run(&dir, &["backup", "-o", copy.to_str().unwrap()]).0);
    assert_eq!(run(&copy, &["list"]).1.lines().count(), 3);
    let _ = fs::remove_dir_all(&dir);
}
