use crate::{
    capture::{
        header_pairs, split_url, version_str, CaptureHandle, CaptureLimits, Exchange, ExchangeMeta,
        Waiting,
    },
    cert::CertificateAuthority,
    rewind::Rewind,
    scope::Scope,
    store::Store,
};

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use http::{
    header::{
        CONNECTION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, HOST, PROXY_AUTHORIZATION,
    },
    uri::{Authority, Scheme},
    HeaderMap, HeaderName, HeaderValue,
};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{
    body::{Body, Frame, Incoming},
    service::service_fn,
    upgrade::Upgraded,
    Method, StatusCode, Uri,
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_tungstenite::WebSocketStream;
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioIo},
};
use pin_project_lite::pin_project;
use serde_json::json;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_graceful::Shutdown;
use tokio_rustls::{rustls, TlsAcceptor};
use tokio_tungstenite::{tungstenite, Connector};

pub const CERT_PREFIX: &str = "http://proxyfor.local/";
pub const DEFAULT_AGENT_HEADER: &str = "x-cleave-agent";
const CERT_INDEX: &str = include_str!("../assets/install-certificate.html");
const MAX_AGENT_LEN: usize = 64;
const DEFAULT_LOG_WAIT: Duration = Duration::from_secs(30);

type Request = hyper::Request<Incoming>;
type Response = hyper::Response<BoxBody<Bytes, anyhow::Error>>;
type ReqBody = BoxBody<Bytes, hyper::Error>;
type UpstreamClient = Client<HttpsConnector<HttpConnector>, ReqBody>;

pub struct ServerBuilder {
    ca: CertificateAuthority,
    reverse_proxy_url: Option<String>,
    store: Option<Arc<Store>>,
    scope: Scope,
    enforce_scope: Option<Scope>,
    limits: CaptureLimits,
    verify_upstream: bool,
    agent_header: String,
    log_wait: Duration,
}

impl ServerBuilder {
    pub fn new(ca: CertificateAuthority) -> Self {
        Self {
            ca,
            reverse_proxy_url: None,
            store: None,
            scope: Scope::all(),
            enforce_scope: None,
            limits: CaptureLimits::default(),
            verify_upstream: false,
            agent_header: DEFAULT_AGENT_HEADER.into(),
            log_wait: DEFAULT_LOG_WAIT,
        }
    }

    pub fn reverse_proxy_url(mut self, reverse_proxy_url: Option<String>) -> Self {
        self.reverse_proxy_url = reverse_proxy_url;
        self
    }

    /// Where to log traffic. Without a store the proxy forwards but logs nothing.
    pub fn store(mut self, store: Option<Arc<Store>>) -> Self {
        self.store = store;
        self
    }

    pub fn scope(mut self, scope: Scope) -> Self {
        self.scope = scope;
        self
    }

    /// Refuse requests to hosts outside this scope (403, recorded in `blocked.jsonl`).
    /// Independent of [`Self::scope`], which only decides logging.
    pub fn enforce_scope(mut self, scope: Option<Scope>) -> Self {
        self.enforce_scope = scope;
        self
    }

    pub fn limits(mut self, limits: CaptureLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn verify_upstream(mut self, verify: bool) -> Self {
        self.verify_upstream = verify;
        self
    }

    pub fn agent_header(mut self, name: &str) -> Self {
        self.agent_header = name.to_lowercase();
        self
    }

    /// How long a request is held back while the log can't be written and too much waits already.
    /// Then it is answered with 503.
    pub fn log_wait(mut self, wait: Duration) -> Self {
        self.log_wait = wait;
        self
    }

    pub fn build(self) -> Result<Arc<Server>> {
        let agent_header = HeaderName::from_bytes(self.agent_header.as_bytes())
            .map_err(|_| anyhow!("Invalid agent header name '{}'", self.agent_header))?;
        let (client, ws_connector) = build_upstream(self.verify_upstream);
        info!(
            "reverse_proxy_url={:?}, log_dir={:?}, scope={:?}, enforce_scope={:?}, limits={:?}, verify_upstream={}",
            self.reverse_proxy_url,
            self.store.as_ref().map(|v| v.dir().display().to_string()),
            self.scope,
            self.enforce_scope,
            self.limits,
            self.verify_upstream,
        );
        Ok(Arc::new(Server {
            ca: self.ca,
            reverse_proxy_url: self.reverse_proxy_url,
            store: self.store,
            scope: self.scope,
            enforce_scope: self.enforce_scope,
            limits: self.limits,
            agent_header,
            log_wait: self.log_wait,
            client,
            ws_connector,
        }))
    }
}

pub struct Server {
    ca: CertificateAuthority,
    reverse_proxy_url: Option<String>,
    store: Option<Arc<Store>>,
    scope: Scope,
    enforce_scope: Option<Scope>,
    limits: CaptureLimits,
    agent_header: HeaderName,
    log_wait: Duration,
    /// One pooled client for every upstream request.
    client: UpstreamClient,
    /// TLS connector for upstream websockets (`None` = tungstenite's default, verifying).
    ws_connector: Option<Connector>,
}

impl Server {
    pub async fn run(self: Arc<Self>, listener: TcpListener) -> Result<oneshot::Sender<()>> {
        info!("Starting HTTP(S) proxy server");
        let (stop_tx, stop_rx) = oneshot::channel();
        tokio::spawn(async move {
            let shutdown = Shutdown::new(async { stop_rx.await.unwrap_or_default() });
            let guard = shutdown.guard_weak();

            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((cnx, _)) = res else {
                            continue;
                        };
                        let stream = TokioIo::new(cnx);
                        let server = self.clone();
                        shutdown.spawn_task(async move {
                            let hyper_service = service_fn(move |request: Request| {
                                server.clone().handle(request, None)
                            });
                            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                                .serve_connection_with_upgrades(stream, hyper_service)
                                .await;
                        });
                    }
                    _ = guard.cancelled() => {
                        break;
                    }
                }
            }
        });
        Ok(stop_tx)
    }

    /// `inherited_agent` is the agent tag of the CONNECT tunnel a request arrived through.
    async fn handle(
        self: Arc<Self>,
        req: Request,
        inherited_agent: Option<String>,
    ) -> Result<Response, hyper::Error> {
        let req_uri = req.uri().to_string();
        let method = req.method().clone();

        let uri = if !req_uri.starts_with('/') {
            req_uri.clone()
        } else if let Some(base_url) = &self.reverse_proxy_url {
            format!("{base_url}{req_uri}")
        } else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "proxyfor: this is a proxy; no reverse proxy url is set",
            ));
        };

        let path = match uri.split_once('?') {
            Some((v, _)) => v,
            None => uri.as_str(),
        };
        if let Some(path) = path.strip_prefix(CERT_PREFIX) {
            return Ok(self.handle_cert_index(path));
        }

        let agent = self
            .agent_from_header(req.headers())
            .or(inherited_agent)
            .or_else(|| agent_from_proxy_auth(req.headers()));

        // Checked before any upstream connection. For CONNECT the tunnel's host is checked here,
        // which also covers raw (non-HTTP) tunnels; each request inside a tunnel comes back through
        // `handle` and is checked again on its own URL.
        let host = if method == Method::CONNECT {
            req.uri()
                .authority()
                .map(|a| a.host().to_lowercase())
                .unwrap_or_default()
        } else {
            split_url(&uri).0
        };
        if let Some(res) = self.check_enforced_scope(&host, &method, &uri, agent.as_deref()) {
            return Ok(res);
        }

        if method == Method::CONNECT {
            return self.handle_connect(req, agent);
        }

        let exchange = self.start_exchange(&uri, &method, &req, agent.clone());
        if let Some(exchange) = &exchange {
            let waiting = Waiting::new(Some(exchange.clone()));
            let room = tokio::time::timeout(self.log_wait, exchange.store().room()).await;
            waiting.done();
            if room.is_err() {
                // Not sent: a request that can't be logged would be missing as evidence.
                let error = "the log can't be written (disk full or database locked?), so this \
                             request was not sent; see proxyfor.log";
                return Ok(self.failed(
                    Some(exchange.clone()),
                    StatusCode::SERVICE_UNAVAILABLE,
                    error,
                ));
            }
        }

        if hyper_tungstenite::is_upgrade_request(&req) {
            let uri: Uri = match uri.parse() {
                Ok(v) => v,
                Err(err) => return Ok(self.upstream_error(exchange, format!("Invalid uri, {err}"))),
            };
            return Ok(self.handle_upgrade_websocket(req, uri, exchange));
        }

        let mut builder = hyper::Request::builder().uri(&uri).method(method.clone());
        for (key, value) in req.headers().iter() {
            if self.is_proxy_only_header(key) || key == HOST {
                continue;
            }
            builder = builder.header(key.clone(), value.clone());
        }

        let capture = exchange.as_ref().map(|v| v.req_body.clone());
        let req_body = BodyWrapper::new(req.into_body(), capture, None).boxed();
        let proxy_req = match builder.body(req_body) {
            Ok(v) => v,
            Err(err) => return Ok(self.upstream_error(exchange, err)),
        };

        let waiting = Waiting::new(exchange.clone());
        let ret = self.client.request(proxy_req).await;
        waiting.done();
        match ret {
            Ok(proxy_res) => Ok(self.process_proxy_res(proxy_res, exchange)),
            Err(err) => {
                let err = match std::error::Error::source(&err) {
                    Some(source) => format!("{err}: {source}"),
                    None => err.to_string(),
                };
                Ok(self.upstream_error(exchange, err))
            }
        }
    }

    /// Under `--enforce-scope`, the 403 response for an out-of-scope host (`None` = allowed).
    fn check_enforced_scope(
        &self,
        host: &str,
        method: &Method,
        uri: &str,
        agent: Option<&str>,
    ) -> Option<Response> {
        let scope = self.enforce_scope.as_ref()?;
        if !host.is_empty() && scope.is_in_scope(host) {
            return None;
        }
        let shown = if host.is_empty() { "(no host)" } else { host };
        warn!("Blocked out-of-scope {method} {uri} (agent {agent:?})");
        if let Some(store) = &self.store {
            let ts = OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default();
            let entry = json!({
                "ts": ts,
                "agent": agent,
                "method": method.as_str(),
                "host": shown,
                "url": uri,
            });
            if let Err(err) = store.write_blocked(&entry) {
                warn!("Failed to record blocked request: {err}");
            }
        }
        let mut res = text_response(
            StatusCode::FORBIDDEN,
            format!("proxyfor: {shown} is out of scope; request blocked (--enforce-scope)\n"),
        );
        res.headers_mut().insert(
            "x-proxyfor-blocked",
            HeaderValue::from_static("out-of-scope"),
        );
        Some(res)
    }

    /// Start logging an exchange, if there is a store and the host is in scope.
    fn start_exchange(
        &self,
        uri: &str,
        method: &Method,
        req: &Request,
        agent: Option<String>,
    ) -> Option<Arc<Exchange>> {
        let store = self.store.as_ref()?;
        let (host, _) = split_url(uri);
        if !self.scope.is_in_scope(&host) {
            return None;
        }
        let req_headers = header_pairs(req.headers())
            .into_iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case(self.agent_header.as_str())
                    && !k.eq_ignore_ascii_case(PROXY_AUTHORIZATION.as_str())
            })
            .collect();
        Some(Exchange::new(
            store.clone(),
            self.limits,
            ExchangeMeta {
                agent,
                method: method.to_string(),
                url: uri.to_string(),
                req_version: version_str(req.version()),
                req_headers,
                ..Default::default()
            },
        ))
    }

    /// Headers meant for the proxy that must not reach the upstream server.
    fn is_proxy_only_header(&self, key: &HeaderName) -> bool {
        key == CONNECTION
            || key == PROXY_AUTHORIZATION
            || key == self.agent_header
            || key.as_str() == "proxy-connection"
    }

    fn agent_from_header(&self, headers: &HeaderMap) -> Option<String> {
        headers
            .get(&self.agent_header)
            .and_then(|v| v.to_str().ok())
            .and_then(clean_agent)
    }

    fn handle_cert_index(&self, path: &str) -> Response {
        if path.is_empty() {
            let mut res = text_response(StatusCode::OK, CERT_INDEX);
            res.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=UTF-8"),
            );
            res
        } else if path == "proxyfor-ca-cert.cer" || path == "proxyfor-ca-cert.pem" {
            let mut res = text_response(StatusCode::OK, self.ca.ca_cert_pem());
            res.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-x509-ca-cert"),
            );
            if let Ok(v) = HeaderValue::from_str(&format!(r#"attachment; filename="{path}""#)) {
                res.headers_mut().insert(CONTENT_DISPOSITION, v);
            }
            res
        } else {
            text_response(StatusCode::NOT_FOUND, "")
        }
    }

    fn handle_upgrade_websocket(
        self: Arc<Self>,
        req: Request,
        uri: Uri,
        exchange: Option<Arc<Exchange>>,
    ) -> Response {
        if let Some(exchange) = &exchange {
            exchange.meta.lock().unwrap_or_else(|e| e.into_inner()).ws = true;
        }
        let mut req = {
            let (mut parts, _) = req.into_parts();
            parts.uri = {
                let mut parts = uri.into_parts();
                parts.scheme = if parts.scheme.unwrap_or(Scheme::HTTP) == Scheme::HTTP {
                    Some("ws".try_into().expect("Failed to convert scheme"))
                } else {
                    Some("wss".try_into().expect("Failed to convert scheme"))
                };
                match Uri::from_parts(parts) {
                    Ok(uri) => uri,
                    Err(err) => {
                        return self.upstream_error(exchange, format!("Invalid uri, {err}"))
                    }
                }
            };
            let proxy_only: Vec<HeaderName> = parts
                .headers
                .keys()
                .filter(|k| self.is_proxy_only_header(k) && *k != CONNECTION)
                .cloned()
                .collect();
            for key in proxy_only {
                parts.headers.remove(key);
            }
            hyper::Request::from_parts(parts, ())
        };

        match hyper_tungstenite::upgrade(&mut req, None) {
            Ok((proxy_res, websocket)) => {
                let server = self.clone();
                let ws_log = exchange
                    .as_ref()
                    .map(|ex| WsLog::new(ex, self.limits.max_body));
                tokio::spawn(async move {
                    let result = match websocket.await {
                        Ok(ws) => server.handle_websocket(ws, req, ws_log.clone()).await,
                        Err(err) => Err(anyhow!("Failed to upgrade to WebSocket: {err}")),
                    };
                    if let (Err(err), Some(log)) = (result, ws_log) {
                        log.error(&err.to_string());
                    }
                });
                self.process_proxy_res(proxy_res, exchange)
            }
            Err(err) => {
                self.upstream_error(exchange, format!("Failed to upgrade to websocket, {err}"))
            }
        }
    }

    async fn handle_websocket(
        self: Arc<Self>,
        client_socket: WebSocketStream<TokioIo<Upgraded>>,
        req: hyper::Request<()>,
        ws_log: Option<WsLog>,
    ) -> Result<()> {
        let (server_socket, _) = tokio_tungstenite::connect_async_tls_with_config(
            req,
            None,
            false,
            self.ws_connector.clone(),
        )
        .await?;

        let (to_client_sink, from_client_stream) = client_socket.split();
        let (to_server_sink, from_server_stream) = server_socket.split();

        let log = ws_log.clone();
        tokio::spawn(async move {
            relay_websocket(from_client_stream, to_server_sink, log, false).await
        });
        tokio::spawn(async move {
            relay_websocket(from_server_stream, to_client_sink, ws_log, true).await
        });
        Ok(())
    }

    fn handle_connect(
        self: Arc<Self>,
        mut req: Request,
        agent: Option<String>,
    ) -> Result<Response, hyper::Error> {
        let authority = match req.uri().authority().cloned() {
            Some(authority) => authority,
            None => return Ok(text_response(StatusCode::BAD_REQUEST, "")),
        };
        let fut = async move {
            let mut errors: Vec<String> = vec![];
            match hyper::upgrade::on(&mut req).await {
                Ok(upgraded) => {
                    let mut upgraded = TokioIo::new(upgraded);
                    let mut buffer = [0; 4];
                    let bytes_read = match upgraded.read_exact(&mut buffer).await {
                        Ok(bytes_read) => bytes_read,
                        Err(err) => {
                            debug!("CONNECT {authority}: no data from client: {err}");
                            return;
                        }
                    };
                    let upgraded = Rewind::new_buffered(
                        upgraded,
                        bytes::Bytes::copy_from_slice(buffer[..bytes_read].as_ref()),
                    );

                    if looks_like_http(&buffer) {
                        if let Err(err) = self
                            .clone()
                            .serve_connect_stream(
                                upgraded,
                                Scheme::HTTP,
                                authority.clone(),
                                agent.clone(),
                            )
                            .await
                        {
                            errors.push(format!("HTTP connect error: {err}"));
                        }
                    } else if buffer[..2] == *b"\x16\x03" {
                        match self.ca.gen_server_config(&authority).await {
                            Ok(server_config) => match TlsAcceptor::from(server_config).accept(upgraded).await {
                                Ok(stream) => {
                                    if let Err(err) = self
                                        .clone()
                                        .serve_connect_stream(stream, Scheme::HTTPS, authority.clone(), agent.clone())
                                        .await
                                    {
                                        if !err.to_string().starts_with("error shutting down connection") {
                                            errors.push(format!("HTTPS connect error: {err}"));
                                        }
                                    }
                                }
                                Err(err) => errors.push(format!(
                                    "Failed to establish TLS connection with the client (does it trust the proxyfor CA, or pin certificates?): {err}"
                                )),
                            },
                            Err(err) => errors.push(format!("Failed to build server config: {err}")),
                        }
                    } else {
                        // Unknown protocol: tunnel it untouched.
                        let mut upgraded = upgraded;
                        match TcpStream::connect(authority.as_str()).await {
                            Ok(mut server) => {
                                if let Err(err) =
                                    tokio::io::copy_bidirectional(&mut upgraded, &mut server).await
                                {
                                    debug!("Tunnel to {authority} ended: {err}");
                                }
                            }
                            Err(err) => {
                                errors.push(format!("Failed to connect to {authority}: {err}"))
                            }
                        }
                    }
                }
                Err(err) => errors.push(format!("Upgrade error: {err}")),
            };
            if !errors.is_empty() {
                self.log_connect_error(&authority, agent, errors.join("\n"));
            }
        };
        tokio::spawn(fut);
        Ok(Response::default())
    }

    /// A CONNECT tunnel that failed (TLS handshake, unreachable host) is logged as its own entry.
    fn log_connect_error(&self, authority: &Authority, agent: Option<String>, error: String) {
        let Some(store) = &self.store else { return };
        if !self.scope.is_in_scope(authority.host()) {
            return;
        }
        let exchange = Exchange::new(
            store.clone(),
            self.limits,
            ExchangeMeta {
                agent,
                method: "CONNECT".into(),
                url: format!("https://{authority}"),
                req_version: "HTTP/1.1".into(),
                ..Default::default()
            },
        );
        exchange.add_error(error);
        exchange.finish();
    }

    async fn serve_connect_stream<I>(
        self: Arc<Self>,
        stream: I,
        scheme: Scheme,
        authority: Authority,
        agent: Option<String>,
    ) -> Result<(), Box<dyn std::error::Error + Sync + Send>>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let service = service_fn(|mut req: Request| {
            if req.version() == hyper::Version::HTTP_10 || req.version() == hyper::Version::HTTP_11
            {
                let (mut parts, body) = req.into_parts();
                parts.uri = {
                    let mut parts = parts.uri.into_parts();
                    parts.scheme = Some(scheme.clone());
                    parts.authority = Some(authority.clone());
                    Uri::from_parts(parts).expect("Failed to build URI")
                };
                req = Request::from_parts(parts, body);
            };
            self.clone().handle(req, agent.clone())
        });

        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
            .serve_connection_with_upgrades(TokioIo::new(stream), service)
            .await
    }

    fn process_proxy_res<T>(
        &self,
        proxy_res: hyper::Response<T>,
        exchange: Option<Arc<Exchange>>,
    ) -> Response
    where
        T: Body<Data = Bytes> + Send + Sync + 'static,
    {
        let (parts, body) = proxy_res.into_parts();
        if let Some(exchange) = &exchange {
            exchange.set_response(parts.status, parts.version, &parts.headers);
        }
        let body = body.map_err(|_| anyhow!("Invalid response")).boxed();
        let capture = exchange.as_ref().map(|v| v.res_body.clone());
        // `from_parts` keeps repeated headers such as several `set-cookie`.
        Response::from_parts(
            parts,
            BoxBody::new(BodyWrapper::new(body, capture, exchange)),
        )
    }

    fn upstream_error(
        &self,
        exchange: Option<Arc<Exchange>>,
        error: impl std::fmt::Display,
    ) -> Response {
        warn!("Upstream error: {error}");
        self.failed(exchange, StatusCode::BAD_GATEWAY, error)
    }

    fn failed(
        &self,
        exchange: Option<Arc<Exchange>>,
        status: StatusCode,
        error: impl std::fmt::Display,
    ) -> Response {
        let error = error.to_string();
        if let Some(exchange) = exchange {
            exchange.add_error(&error);
            exchange.finish();
        }
        text_response(status, format!("proxyfor: {error}"))
    }
}

/// Upstream HTTP client and websocket connector. Without verification, any upstream certificate
/// is accepted (self-signed lab and internal targets).
fn build_upstream(verify: bool) -> (UpstreamClient, Option<Connector>) {
    let builder = HttpsConnectorBuilder::new();
    if verify {
        let https = builder
            .with_webpki_roots()
            .https_or_http()
            .enable_all_versions()
            .build();
        (Client::builder(TokioExecutor::new()).build(https), None)
    } else {
        let tls = insecure_tls_config();
        let https = builder
            .with_tls_config((*tls).clone())
            .https_or_http()
            .enable_all_versions()
            .build();
        (
            Client::builder(TokioExecutor::new()).build(https),
            Some(Connector::Rustls(tls)),
        )
    }
}

fn insecure_tls_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("Failed to set TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    Arc::new(config)
}

#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// First bytes of a plain HTTP/1 request (sent through CONNECT without TLS).
fn looks_like_http(buf: &[u8; 4]) -> bool {
    matches!(
        buf,
        b"GET " | b"POST" | b"PUT " | b"HEAD" | b"DELE" | b"OPTI" | b"PATC" | b"TRAC"
    )
}

/// Agent tag from `Proxy-Authorization: Basic base64(agent:anything)`, which curl and most HTTP
/// clients send for a proxy url like `http://explorer-1:x@127.0.0.1:8080`.
fn agent_from_proxy_auth(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(PROXY_AUTHORIZATION)?.to_str().ok()?;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let user = decoded.split(':').next()?;
    clean_agent(user)
}

fn clean_agent(value: &str) -> Option<String> {
    let value: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_AGENT_LEN)
        .collect();
    (!value.is_empty()).then_some(value)
}

fn text_response(status: StatusCode, body: impl Into<String>) -> Response {
    let body = Bytes::from(body.into());
    let mut res = Response::new(
        Full::new(body.clone())
            .map_err(|err| anyhow!("{err}"))
            .boxed(),
    );
    *res.status_mut() = status;
    if let Ok(v) = HeaderValue::from_str(&body.len().to_string()) {
        res.headers_mut().insert(CONTENT_LENGTH, v);
    }
    res
}

/// Logs the websocket messages of one exchange, one JSON object per line.
#[derive(Clone)]
struct WsLog {
    store: Arc<Store>,
    id: u64,
    max: usize,
}

impl WsLog {
    fn new(exchange: &Exchange, max: usize) -> Self {
        exchange.store().queue_ws(exchange.id, vec![]);
        Self {
            store: exchange.store().clone(),
            id: exchange.id,
            max,
        }
    }

    fn write(&self, value: serde_json::Value) {
        self.store
            .queue_ws(self.id, format!("{value}\n").into_bytes());
    }

    fn message(&self, message: &tungstenite::Message, server_to_client: bool) {
        let dir = if server_to_client { "s2c" } else { "c2s" };
        let (kind, data, size) = match message {
            tungstenite::Message::Text(text) => {
                let text = text.as_str();
                let cut = floor_char_boundary(text, self.max);
                ("text", text[..cut].to_string(), text.len())
            }
            tungstenite::Message::Binary(bin) => (
                "binary",
                STANDARD.encode(&bin[..bin.len().min(self.max)]),
                bin.len(),
            ),
            _ => return,
        };
        self.write(json!({
            "ts": now(),
            "dir": dir,
            "type": kind,
            "size": size,
            "truncated": size > self.max,
            "data": data,
        }));
    }

    fn error(&self, error: &str) {
        self.write(json!({ "ts": now(), "type": "error", "data": error }));
    }
}

fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

fn floor_char_boundary(text: &str, max: usize) -> usize {
    if text.len() <= max {
        return text.len();
    }
    let mut i = max;
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

async fn relay_websocket(
    mut stream: impl Stream<Item = Result<tungstenite::Message, tungstenite::Error>>
        + Unpin
        + Send
        + 'static,
    mut sink: impl Sink<tungstenite::Message, Error = tungstenite::Error> + Unpin + Send + 'static,
    log: Option<WsLog>,
    server_to_client: bool,
) {
    while let Some(message) = stream.next().await {
        match message {
            Ok(message) => {
                if let Some(log) = &log {
                    log.message(&message, server_to_client);
                }
                if let Err(err) = sink.send(message).await {
                    if !ignore_tungstenite_error(&err) {
                        if let Some(log) = &log {
                            log.error(&format!("Websocket send error: {err}"));
                        }
                    }
                }
            }
            Err(err) => {
                if !ignore_tungstenite_error(&err) {
                    if let Some(log) = &log {
                        log.error(&format!("Websocket message error: {err}"));
                    }
                }
                let _ = sink.send(tungstenite::Message::Close(None)).await;
                break;
            }
        }
    }
}

fn ignore_tungstenite_error(err: &tungstenite::Error) -> bool {
    matches!(
        err,
        tungstenite::Error::ConnectionClosed
            | tungstenite::Error::AlreadyClosed
            | tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
            )
    )
}

pin_project! {
    /// Passes a body through unchanged while copying it into a capture buffer. When it carries
    /// the exchange (response side), the exchange is written once the body ends or is dropped.
    pub struct BodyWrapper<B> {
        #[pin]
        inner: B,
        capture: Option<CaptureHandle>,
        exchange: Option<Arc<Exchange>>,
    }
    impl<B> PinnedDrop for BodyWrapper<B> {
        fn drop(this: Pin<&mut Self>) {
            if let Some(exchange) = this.exchange.as_ref() {
                exchange.finish();
            }
        }
    }
}

impl<B> BodyWrapper<B> {
    pub fn new(inner: B, capture: Option<CaptureHandle>, exchange: Option<Arc<Exchange>>) -> Self {
        Self {
            inner,
            capture,
            exchange,
        }
    }
}

impl<B> Body for BodyWrapper<B>
where
    B: Body<Data = Bytes> + Send + Sync + 'static,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(data), Some(capture)) = (frame.data_ref(), this.capture.as_ref()) {
                    capture.lock().unwrap_or_else(|e| e.into_inner()).push(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                if let Some(exchange) = this.exchange.as_ref() {
                    exchange.finish();
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}
