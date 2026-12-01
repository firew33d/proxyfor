mod common;

use crate::common::{build_proxy_client, start_http_server, start_proxy};
use proxyfor::server::CERT_PREFIX;

use anyhow::Result;

#[tokio::test]
async fn test_cert_page() -> Result<()> {
    let (proxy_addr, stop_proxy) = start_proxy().await?;
    let (_server_addr, stop_server) = start_http_server().await?;

    let client = build_proxy_client(&proxy_addr.to_string())?;

    let res = client.get(CERT_PREFIX).send().await?;

    assert_eq!(res.status(), 200);
    insta::assert_snapshot!(res.text().await?);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_cert_cer() -> Result<()> {
    let (proxy_addr, stop_proxy) = start_proxy().await?;
    let (_server_addr, stop_server) = start_http_server().await?;

    let client = build_proxy_client(&proxy_addr.to_string())?;

    let res = client
        .get(format!("{}proxyfor-ca-cert.cer", CERT_PREFIX))
        .send()
        .await?;

    assert_eq!(res.status(), 200);
    insta::assert_snapshot!(res.text().await?);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_cert_pem() -> Result<()> {
    let (proxy_addr, stop_proxy) = start_proxy().await?;
    let (_server_addr, stop_server) = start_http_server().await?;

    let client = build_proxy_client(&proxy_addr.to_string())?;

    let res = client
        .get(format!("{}proxyfor-ca-cert.pem", CERT_PREFIX))
        .send()
        .await?;

    assert_eq!(res.status(), 200);
    insta::assert_snapshot!(res.text().await?);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[test]
fn test_leaf_cert_ip_san_and_server_auth() -> Result<()> {
    let ca = common::build_ca()?;
    let der = ca.gen_cert(&"10.0.0.5:443".parse()?)?;
    let der = der.as_ref();
    // IP SAN: context tag [7] with the 4 address bytes
    assert!(der.windows(6).any(|w| w == [0x87, 0x04, 10, 0, 0, 5]));
    // EKU serverAuth OID 1.3.6.1.5.5.7.3.1
    assert!(der
        .windows(8)
        .any(|w| w == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]));
    let der = ca.gen_cert(&"example.com".parse()?)?;
    assert!(der.as_ref().windows(11).any(|w| w == b"example.com"));
    Ok(())
}
