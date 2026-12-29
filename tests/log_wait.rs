//! What a client sees when the log can't be written for a long time.

mod common;

use crate::common::{build_ca, build_proxy_client, run_proxy_server, start_http_server};

use anyhow::Result;
use proxyfor::{
    db::DB_FILE,
    server::ServerBuilder,
    store::{read_index, Finished, IndexEntry, Store},
};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn a_request_that_cannot_be_logged_is_refused_with_a_reason() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("proxyfor-log-wait-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(Store::open(&dir)?);
    let server = ServerBuilder::new(build_ca()?)
        .store(Some(store.clone()))
        .log_wait(Duration::from_millis(200))
        .build()?;
    let (server_addr, stop_server) = start_http_server().await?;
    let (proxy_addr, stop_proxy) = run_proxy_server(server).await?;
    let client = build_proxy_client(&proxy_addr.to_string())?;
    let url = format!("http://{server_addr}/hello");

    // another program locks the database, and more than fits is waiting already
    let other = rusqlite::Connection::open(dir.join(DB_FILE))?;
    other.execute_batch("BEGIN IMMEDIATE")?;
    let entry = IndexEntry {
        id: store.alloc_id(),
        ..Default::default()
    };
    let finished = Finished {
        entry,
        raw_req: None,
        raw_res: None,
    };
    store.queue(async move { finished }, 1024 * 1024 * 1024);

    let res = client.get(&url).send().await?;
    assert_eq!(res.status(), 503);
    let text = res.text().await?;
    assert!(text.contains("was not sent"), "{text}");

    // the log can be written again: requests go through, and the refused one is there too
    other.execute_batch("COMMIT")?;
    tokio::time::timeout(Duration::from_secs(10), store.room()).await?;
    assert_eq!(client.get(&url).send().await?.status(), 200);
    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    drop(client);
    tokio::task::spawn_blocking(move || store.close()).await??;
    let entries = read_index(&dir)?;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[1].status, None);
    assert!(entries[1]
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("was not sent"));
    assert_eq!(entries[2].status, Some(200));
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
