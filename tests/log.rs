mod common;

use crate::common::{
    build_ca, build_proxy_client, run_proxy_server, start_http_server, HELLO_WORLD,
};

use anyhow::Result;
use async_http_proxy::http_connect_tokio;
use proxyfor::{
    capture::CaptureLimits,
    query::{Filter, LogDir, SearchOptions},
    scope::Scope,
    server::ServerBuilder,
    store::{read_index, IndexEntry, LogFormat, Part, Store},
};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("proxyfor-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn stored_text(dir: &std::path::Path, id: u64, part: Part) -> Result<String> {
    Ok(String::from_utf8(LogDir::new(dir).raw(id, part, false)?)?)
}

/// Run every test against both log formats.
macro_rules! both_formats {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(#[tokio::test]
            async fn $name() -> anyhow::Result<()> {
                super::$name(super::LogFormat::Sqlite).await
            })*
        }
        mod files {
            $(#[tokio::test]
            async fn $name() -> anyhow::Result<()> {
                super::$name(super::LogFormat::Files).await
            })*
        }
    };
}

both_formats!(
    logs_and_queries_exchanges,
    scope_limits_logging_not_forwarding,
    body_cap_truncates,
    connect_tunnel_inherits_proxy_auth_agent,
    websocket_messages_logged,
);

/// Exchanges are written in the background; wait until `n` are in the index.
async fn wait_for(dir: &std::path::Path, n: usize) -> Vec<IndexEntry> {
    for _ in 0..100 {
        if let Ok(entries) = read_index(dir) {
            if entries.len() >= n {
                return entries;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    read_index(dir).unwrap_or_default()
}

async fn start_logging_proxy(
    dir: &PathBuf,
    format: LogFormat,
    scope: Scope,
    limits: CaptureLimits,
) -> Result<(std::net::SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let store = Arc::new(Store::open_as(dir, format)?);
    let server = ServerBuilder::new(build_ca()?)
        .store(Some(store))
        .scope(scope)
        .limits(limits)
        .build()?;
    run_proxy_server(server).await
}

async fn logs_and_queries_exchanges(format: LogFormat) -> Result<()> {
    let dir = temp_dir(&format!("basic-{format:?}"));
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) =
        start_logging_proxy(&dir, format, Scope::all(), CaptureLimits::default()).await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;
    let base = format!("http://localhost:{}", server_addr.port());

    let res = client
        .get(format!("{base}/hello"))
        .header("x-cleave-agent", "explorer-1")
        .send()
        .await?;
    assert_eq!(res.text().await?, HELLO_WORLD);
    let res = client
        .post(format!("{base}/echo?debug=1"))
        .header("content-type", "application/json")
        .body(r#"{"q":"needle-in-body"}"#)
        .send()
        .await?;
    assert_eq!(res.text().await?, r#"{"q":"needle-in-body"}"#);
    let res = client.get(format!("{base}/hello/gzip")).send().await?;
    assert_eq!(res.status(), 200);
    let res = client.get(format!("{base}/cookies")).send().await?;
    // both set-cookie headers must survive the proxy
    assert_eq!(res.headers().get_all("set-cookie").iter().count(), 2);
    let _ = res.text().await?;
    let res = client.get(format!("{base}/image.png")).send().await?;
    let _ = res.bytes().await?;

    let entries = wait_for(&dir, 5).await;
    assert_eq!(entries.len(), 5);
    let ids: Vec<u64> = entries.iter().map(|e| e.id).collect();
    assert_eq!(ids, vec![1, 2, 3, 4, 5]);

    let hello = &entries[0];
    assert_eq!(hello.agent.as_deref(), Some("explorer-1"));
    assert_eq!(hello.status, Some(200));
    assert_eq!(hello.host, "localhost");
    assert_eq!(hello.path, "/hello");

    let raw_req = stored_text(&dir, 1, Part::Req)?;
    assert!(raw_req.starts_with("GET /hello HTTP/1.1\r\n"));
    // the agent tag is stripped from what was logged (and forwarded)
    assert!(!raw_req.to_lowercase().contains("x-cleave-agent"));

    // gzip response is stored decoded
    let raw_gzip = stored_text(&dir, 3, Part::Res)?;
    assert!(raw_gzip.ends_with(HELLO_WORLD));

    // media bodies are skipped but the exchange is logged
    let image = &entries[4];
    assert_eq!(image.res_skipped.as_deref(), Some("media"));
    let raw_image = LogDir::new(&dir).raw(5, Part::Res, false)?;
    assert!(!raw_image.windows(4).any(|w| w == b"PNG "));

    let log = LogDir::new(&dir);

    // list filters
    let out = log.list(
        &Filter {
            method: Some("post".into()),
            ..Default::default()
        },
        50,
        false,
    )?;
    let rows: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], 2);
    let out = log.list(
        &Filter {
            agent: Some("explorer-*".into()),
            ..Default::default()
        },
        50,
        false,
    )?;
    assert_eq!(out.lines().count(), 1);
    let out = log.list(
        &Filter {
            param: Some("debug".into()),
            ..Default::default()
        },
        50,
        false,
    )?;
    assert_eq!(out.lines().count(), 1);
    let out = log.list(
        &Filter {
            path: Some("/^\\/hello/".into()),
            ..Default::default()
        },
        50,
        false,
    )?;
    assert_eq!(out.lines().count(), 2);
    let out = log.list(&Filter::default(), 2, false)?;
    let rows: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        rows.iter()
            .map(|r| r["id"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![4, 5]
    );

    // search in bodies (request and response)
    let out = log.search(
        "NEEDLE-in-body",
        &SearchOptions::default(),
        &Filter::default(),
    )?;
    let hit: Value = serde_json::from_str(out.lines().next().unwrap())?;
    assert_eq!(hit["id"], 2);
    let parts: Vec<&str> = hit["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["in"].as_str().unwrap())
        .collect();
    assert_eq!(parts, vec!["req", "res"]);
    let opts = SearchOptions {
        regex: true,
        part: "res".into(),
        ..Default::default()
    };
    let out = log.search(r"token.:.s3cr3t", &opts, &Filter::default())?;
    assert_eq!(out.lines().count(), 1);

    // show + curl
    let shown: Value = serde_json::from_str(&log.show(2, "all", 8192, false)?)?;
    assert!(shown["request"]
        .as_str()
        .unwrap()
        .contains("needle-in-body"));
    match format {
        LogFormat::Files => assert!(shown["files"]["req"]
            .as_str()
            .unwrap()
            .ends_with("000002.req")),
        _ => {
            assert!(shown["files"].as_object().unwrap().is_empty());
            assert!(shown["export"].as_str().unwrap().contains("export 2"));
        }
    }
    assert_eq!(
        dir.join("raw").exists(),
        format == LogFormat::Files,
        "only the file format writes raw files"
    );
    let md = log.show(2, "all", 8192, true)?;
    assert!(md.contains("## Request") && md.contains("## Response"));
    let curl = log.curl(2, None)?;
    assert!(curl.contains("-X POST"));
    assert!(curl.contains(r#"--data-raw '{"q":"needle-in-body"}'"#));

    // overviews
    let hosts = log.hosts(&Filter::default(), false)?;
    let host: Value = serde_json::from_str(hosts.lines().next().unwrap())?;
    assert_eq!(host["host"], "localhost");
    assert_eq!(host["count"], 5);
    let endpoints = log.endpoints(&Filter::default(), false)?;
    assert_eq!(endpoints.lines().count(), 5);
    assert!(endpoints.contains(r#""params":["debug"]"#));

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

async fn scope_limits_logging_not_forwarding(format: LogFormat) -> Result<()> {
    let dir = temp_dir(&format!("scope-{format:?}"));
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) = start_logging_proxy(
        &dir,
        format,
        Scope::parse("127.0.0.1\n"),
        CaptureLimits::default(),
    )
    .await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;

    // out of scope: forwarded, not logged
    let res = client
        .get(format!("http://localhost:{}/hello", server_addr.port()))
        .send()
        .await?;
    assert_eq!(res.text().await?, HELLO_WORLD);
    // in scope: logged
    let res = client
        .get(format!("http://127.0.0.1:{}/hello", server_addr.port()))
        .send()
        .await?;
    assert_eq!(res.text().await?, HELLO_WORLD);

    let entries = wait_for(&dir, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let entries = if entries.len() == 1 {
        read_index(&dir)?
    } else {
        entries
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].host, "127.0.0.1");

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

async fn body_cap_truncates(format: LogFormat) -> Result<()> {
    let dir = temp_dir(&format!("cap-{format:?}"));
    let (server_addr, stop_server) = start_http_server().await?;
    let limits = CaptureLimits {
        max_body: 10,
        log_media: false,
    };
    let (proxy_addr, stop_proxy) = start_logging_proxy(&dir, format, Scope::all(), limits).await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;

    let body = "0123456789abcdefghij";
    let res = client
        .post(format!("http://localhost:{}/echo", server_addr.port()))
        .body(body)
        .send()
        .await?;
    // the client still gets everything
    assert_eq!(res.text().await?, body);

    let entries = wait_for(&dir, 1).await;
    let e = &entries[0];
    assert!(e.req_truncated && e.res_truncated);
    assert_eq!(e.req_size, 20);
    assert_eq!(e.res_size, 20);
    let raw = stored_text(&dir, 1, Part::Res)?;
    assert!(raw.ends_with("\r\n\r\n0123456789"));

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// The agent tag from the proxy-auth username of a CONNECT tunnel applies to the requests inside it.
async fn connect_tunnel_inherits_proxy_auth_agent(format: LogFormat) -> Result<()> {
    let dir = temp_dir(&format!("connect-{format:?}"));
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) =
        start_logging_proxy(&dir, format, Scope::all(), CaptureLimits::default()).await?;

    let mut stream = TcpStream::connect(proxy_addr).await?;
    let connect = format!(
        "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nProxy-Authorization: Basic ZXhwbG9pdGVyLTI6eA==\r\n\r\n",
        addr = server_addr
    );
    stream.write_all(connect.as_bytes()).await?;
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).await?;
    assert!(std::str::from_utf8(&buf[..n])?.starts_with("HTTP/1.1 200"));

    let get = format!("GET /hello HTTP/1.1\r\nHost: {server_addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(get.as_bytes()).await?;
    let mut res = String::new();
    stream.read_to_string(&mut res).await?;
    assert!(res.ends_with(HELLO_WORLD));

    let entries = wait_for(&dir, 1).await;
    assert_eq!(entries[0].agent.as_deref(), Some("exploiter-2"));
    assert_eq!(entries[0].path, "/hello");
    let raw = stored_text(&dir, 1, Part::Req)?;
    assert!(!raw.to_lowercase().contains("proxy-authorization"));

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

async fn websocket_messages_logged(format: LogFormat) -> Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let dir = temp_dir(&format!("ws-{format:?}"));
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) =
        start_logging_proxy(&dir, format, Scope::all(), CaptureLimits::default()).await?;

    let mut stream = TcpStream::connect(proxy_addr).await?;
    http_connect_tokio(
        &mut stream,
        &server_addr.ip().to_string(),
        server_addr.port(),
    )
    .await?;
    let (mut ws, _) =
        tokio_tungstenite::client_async(format!("ws://{server_addr}"), stream).await?;
    ws.send(Message::Text("ping-from-agent".into())).await?;
    let reply = ws.next().await.unwrap()?;
    assert_eq!(reply.to_string(), common::WORLD);
    ws.close(None).await?;

    let entries = wait_for(&dir, 1).await;
    assert!(entries[0].ws);
    assert_eq!(entries[0].status, Some(101));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let log = LogDir::new(&dir);
    let opts = SearchOptions {
        part: "ws".into(),
        ..Default::default()
    };
    let out = log.search("ping-from-agent", &opts, &Filter::default())?;
    assert_eq!(out.lines().count(), 1);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
