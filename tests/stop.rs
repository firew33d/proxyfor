//! A normal stop (SIGTERM) of the real program must not lose anything it has seen.
#![cfg(unix)]

use anyhow::{ensure, Result};
use proxyfor::{
    query::LogDir,
    store::{read_index, Part},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::Duration,
};

const BACKLOG: usize = 3000;
const CLIENTS: usize = 8;

/// `/n/…` answers, `/stream` sends one event and stays open, `/slow` never answers.
fn start_upstream() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || serve(stream));
        }
    });
    Ok(addr)
}

fn serve(stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut stream = stream;
    loop {
        let Some(path) = read_head(&mut reader)? else {
            return Ok(());
        };
        if path.contains("/slow") {
            std::thread::sleep(Duration::from_secs(60));
        } else if path.contains("/stream") {
            let event = "data: first-event\n\n";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
                event.len()
            )?;
            std::thread::sleep(Duration::from_secs(60));
        } else {
            let body = format!("{{\"path\":\"{path}\"}}");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )?;
        }
    }
}

/// The second word of the first line; the rest of the head is skipped.
fn read_head(reader: &mut impl BufRead) -> Result<Option<String>> {
    let mut first = String::new();
    if reader.read_line(&mut first)? == 0 {
        return Ok(None);
    }
    let mut line = String::new();
    while reader.read_line(&mut line)? > 2 {
        line.clear();
    }
    Ok(first.split(' ').nth(1).map(str::to_string))
}

struct Proxy {
    child: Child,
    addr: SocketAddr,
}

impl Proxy {
    fn start(dir: &std::path::Path, format: &str) -> Result<Self> {
        let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let child = Command::new(env!("CARGO_BIN_EXE_proxyfor"))
            .args(["serve", "-l", &addr.to_string(), "--log-format", format])
            .arg("-d")
            .arg(dir.join("log"))
            .env("PROXYFOR_HOME", dir.join("home"))
            .env_remove("PROXYFOR_LOG_DIR")
            .stderr(Stdio::null())
            .spawn()?;
        let proxy = Self { child, addr };
        for _ in 0..600 {
            if TcpStream::connect(addr).is_ok() {
                return Ok(proxy);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        anyhow::bail!("the proxy did not start")
    }

    fn get(&self, upstream: SocketAddr, path: &str) -> Result<TcpStream> {
        let mut stream = TcpStream::connect(self.addr)?;
        write!(
            stream,
            "GET http://{upstream}{path} HTTP/1.1\r\nhost: {upstream}\r\n\r\n"
        )?;
        Ok(stream)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn stop_loses_nothing(format: &str) -> Result<()> {
    let dir = std::env::temp_dir().join(format!("proxyfor-stop-{format}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let upstream = start_upstream()?;
    let mut proxy = Proxy::start(&dir, format)?;

    let _slow = proxy.get(upstream, "/slow")?;
    let mut stream = proxy.get(upstream, "/stream")?;
    let mut seen = Vec::new();
    while !seen.windows(11).any(|w| w == b"first-event") {
        let mut buf = [0; 1024];
        let n = stream.read(&mut buf)?;
        ensure!(n > 0, "the stream ended early");
        seen.extend_from_slice(&buf[..n]);
    }
    // Every one of these was answered in full before the stop
    std::thread::scope(|scope| {
        for client in 0..CLIENTS {
            let proxy = &proxy;
            scope.spawn(move || {
                let stream = TcpStream::connect(proxy.addr).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut stream = stream;
                for n in 0..BACKLOG / CLIENTS {
                    let path = format!("/n/{client}/{n}");
                    write!(
                        stream,
                        "GET http://{upstream}{path} HTTP/1.1\r\nhost: {upstream}\r\n\r\n"
                    )
                    .unwrap();
                    read_head(&mut reader).unwrap();
                    let mut body = vec![0; format!("{{\"path\":\"{path}\"}}").len()];
                    reader.read_exact(&mut body).unwrap();
                }
            });
        }
    });
    let pid = proxy.child.id().to_string();
    ensure!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()?
        .success());
    ensure!(proxy.child.wait()?.success(), "the proxy failed to stop");

    let log = dir.join("log");
    let entries = read_index(&log)?;
    let backlog = entries.iter().filter(|e| e.path.starts_with("/n/"));
    assert_eq!(backlog.count(), BACKLOG);
    let find = |path: &str| entries.iter().find(|e| e.path == path);
    let stream = find("/stream").expect("the open stream is logged");
    assert_eq!(stream.status, Some(200));
    let raw = LogDir::new(&log).raw(stream.id, Part::Res, true)?;
    assert_eq!(raw, b"data: first-event\n\n");
    let slow = find("/slow").expect("the request without an answer is logged");
    assert_eq!(slow.status, None);
    assert!(slow
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("No response"));
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn stop_loses_nothing_sqlite() -> Result<()> {
    stop_loses_nothing("sqlite")
}

#[test]
fn stop_loses_nothing_files() -> Result<()> {
    stop_loses_nothing("files")
}
