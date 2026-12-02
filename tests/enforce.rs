mod common;

use crate::common::{
    build_ca, build_proxy_client, run_proxy_server, start_http_server, HELLO_WORLD,
};

use anyhow::Result;
use async_http_proxy::http_connect_tokio;
use proxyfor::{
    scope::Scope,
    server::ServerBuilder,
    store::{Store, BLOCKED_FILE},
};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc};
use tokio::net::TcpStream;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("proxyfor-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn blocked_lines(dir: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join(BLOCKED_FILE))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("blocked.jsonl line is JSON"))
        .collect()
}

/// Only `localhost` is in scope; the test server also answers on `127.0.0.1`, which is not.
async fn start_enforcing_proxy(
    dir: &PathBuf,
) -> Result<(std::net::SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let server = ServerBuilder::new(build_ca()?)
        .store(Some(Arc::new(Store::open(dir)?)))
        .enforce_scope(Some(Scope::parse("localhost\n")))
        .build()?;
    run_proxy_server(server).await
}

#[tokio::test]
async fn enforce_scope_blocks_plain_http() -> Result<()> {
    let dir = temp_dir("enforce-http");
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) = start_enforcing_proxy(&dir).await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;

    let res = client
        .get(format!("http://localhost:{}/hello", server_addr.port()))
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);

    let res = client
        .get(format!("http://127.0.0.1:{}/hello", server_addr.port()))
        .header("x-cleave-agent", "explorer-1")
        .send()
        .await?;
    assert_eq!(res.status(), 403);
    assert_eq!(res.headers()["x-proxyfor-blocked"], "out-of-scope");
    assert!(res.text().await?.contains("127.0.0.1 is out of scope"));

    let blocked = blocked_lines(&dir);
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["host"], "127.0.0.1");
    assert_eq!(blocked[0]["method"], "GET");
    assert_eq!(blocked[0]["agent"], "explorer-1");

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn enforce_scope_blocks_connect_tunnels() -> Result<()> {
    let dir = temp_dir("enforce-connect");
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) = start_enforcing_proxy(&dir).await?;

    // Out of scope: the tunnel itself is refused, so no TLS or raw bytes ever reach the target.
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let refused = http_connect_tokio(&mut stream, "127.0.0.1", server_addr.port()).await;
    assert!(
        refused.is_err(),
        "CONNECT to an out-of-scope host must fail"
    );

    // In scope: the tunnel opens.
    let mut stream = TcpStream::connect(proxy_addr).await?;
    http_connect_tokio(&mut stream, "localhost", server_addr.port()).await?;

    let blocked = blocked_lines(&dir);
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["method"], "CONNECT");
    assert_eq!(blocked[0]["host"], "127.0.0.1");

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn enforce_scope_blocks_https_through_the_proxy() -> Result<()> {
    let dir = temp_dir("enforce-https");
    let (proxy_addr, stop_proxy) = start_enforcing_proxy(&dir).await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;

    // reqwest opens a CONNECT tunnel for https; the proxy refuses it before any upstream dial.
    let res = client.get("https://out-of-scope.invalid/").send().await;
    assert!(res.is_err());
    let blocked = blocked_lines(&dir);
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["host"], "out-of-scope.invalid");

    let _ = stop_proxy.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn enforce_scope_without_store_still_blocks() -> Result<()> {
    let (server_addr, stop_server) = start_http_server().await?;
    let server = ServerBuilder::new(build_ca()?)
        .enforce_scope(Some(Scope::parse("localhost\n")))
        .build()?;
    let (proxy_addr, stop_proxy) = run_proxy_server(server).await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;

    let res = client
        .get(format!("http://127.0.0.1:{}/hello", server_addr.port()))
        .send()
        .await?;
    assert_eq!(res.status(), 403);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}
