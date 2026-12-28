//! Per-exchange capture: buffers bodies (capped) while they stream through, then writes the
//! finished exchange to the [`Store`] once the response body ends or is dropped.

use crate::store::{Finished, IndexEntry, Store};

use async_compression::tokio::bufread::{BrotliDecoder, DeflateDecoder, GzipDecoder, ZstdDecoder};
use http::{HeaderMap, StatusCode, Version};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Limits applied to every captured body.
#[derive(Debug, Clone, Copy)]
pub struct CaptureLimits {
    /// Max stored bytes per body (after decoding for responses).
    pub max_body: usize,
    /// Store response bodies of images, video, audio, fonts and archives.
    pub log_media: bool,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_body: 2 * 1024 * 1024,
            log_media: false,
        }
    }
}

/// A body buffer that stops storing at `cap` but keeps counting.
#[derive(Debug, Default)]
pub struct BodyCapture {
    pub data: Vec<u8>,
    pub cap: usize,
    pub total: u64,
    pub truncated: bool,
    /// When false, only the size is counted.
    pub store: bool,
}

impl BodyCapture {
    pub fn new(cap: usize, store: bool) -> Self {
        Self {
            cap,
            store,
            ..Default::default()
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len() as u64;
        if !self.store {
            return;
        }
        let room = self.cap.saturating_sub(self.data.len());
        if chunk.len() > room {
            self.truncated = true;
        }
        self.data.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
}

pub type CaptureHandle = Arc<Mutex<BodyCapture>>;

/// Metadata of one logged exchange, filled in as it progresses.
#[derive(Debug, Default)]
pub struct ExchangeMeta {
    pub agent: Option<String>,
    pub method: String,
    pub url: String,
    pub req_version: String,
    pub req_headers: Vec<(String, String)>,
    pub status: Option<u16>,
    pub res_version: String,
    pub res_headers: Vec<(String, String)>,
    pub res_skipped: Option<String>,
    pub ws: bool,
    pub error: Option<String>,
}

/// One logged exchange. Shared between the request body, the response body and error paths;
/// whichever calls [`Exchange::finish`] first writes it.
#[derive(Debug)]
pub struct Exchange {
    pub id: u64,
    store: Arc<Store>,
    limits: CaptureLimits,
    start: OffsetDateTime,
    pub meta: Mutex<ExchangeMeta>,
    pub req_body: CaptureHandle,
    pub res_body: CaptureHandle,
    finished: AtomicBool,
}

impl Exchange {
    pub fn new(store: Arc<Store>, limits: CaptureLimits, meta: ExchangeMeta) -> Arc<Self> {
        Arc::new(Self {
            id: store.alloc_id(),
            store,
            limits,
            start: OffsetDateTime::now_utc(),
            meta: Mutex::new(meta),
            req_body: Arc::new(Mutex::new(BodyCapture::new(limits.max_body, true))),
            res_body: Arc::new(Mutex::new(BodyCapture::new(limits.max_body, true))),
            finished: AtomicBool::new(false),
        })
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn set_response(&self, status: StatusCode, version: Version, headers: &HeaderMap) {
        let mime = mime_of(headers);
        let skip = !self.limits.log_media && is_media_mime(&mime);
        if skip {
            lock(&self.res_body).store = false;
        }
        let mut meta = lock(&self.meta);
        meta.status = Some(status.as_u16());
        meta.res_version = version_str(version);
        meta.res_headers = header_pairs(headers);
        if skip {
            meta.res_skipped = Some("media".into());
        }
    }

    pub fn add_error(&self, error: impl std::fmt::Display) {
        let mut meta = lock(&self.meta);
        let error = error.to_string();
        meta.error = Some(match meta.error.take() {
            Some(prev) => format!("{prev}\n{error}"),
            None => error,
        });
    }

    /// Hand the exchange to the log writer (once).
    pub fn finish(self: &Arc<Self>) {
        if !self.finished.swap(true, Ordering::SeqCst) {
            // The writer can be behind; the exchange ended now.
            let end = OffsetDateTime::now_utc();
            let this = self.clone();
            let bodies =
                lock(&self.req_body).data.capacity() + lock(&self.res_body).data.capacity();
            self.store
                .queue(async move { this.build(end).await }, bodies);
        }
    }

    async fn build(&self, end: OffsetDateTime) -> Finished {
        let (req_data, req_total, req_truncated) = {
            let mut body = lock(&self.req_body);
            (std::mem::take(&mut body.data), body.total, body.truncated)
        };
        let (res_data, res_total, res_truncated) = {
            let mut body = lock(&self.res_body);
            (std::mem::take(&mut body.data), body.total, body.truncated)
        };
        let meta = std::mem::take(&mut *lock(&self.meta));

        let encoding = header_value(&meta.res_headers, "content-encoding").unwrap_or_default();
        let (res_data, decoded_truncated) =
            decode_body(&encoding, res_data, self.limits.max_body).await;

        let (host, path) = split_url(&meta.url);
        let raw_req = render_request(&meta, &host, &path, &req_data);
        let raw_res = meta
            .status
            .map(|status| render_response(&meta.res_version, status, &meta.res_headers, &res_data));

        let entry = IndexEntry {
            id: self.id,
            ts: self.start.format(&Rfc3339).unwrap_or_default(),
            ms: Some((end - self.start).whole_milliseconds().max(0) as u64),
            agent: meta.agent.clone(),
            method: meta.method.clone(),
            url: meta.url.clone(),
            host,
            path,
            status: meta.status,
            req_mime: header_mime(&meta.req_headers),
            res_mime: header_mime(&meta.res_headers),
            req_size: req_total,
            res_size: res_total,
            req_truncated,
            res_truncated: res_truncated || decoded_truncated,
            res_skipped: meta.res_skipped.clone(),
            ws: meta.ws,
            error: meta.error.clone(),
        };
        Finished {
            entry,
            raw_req: Some(raw_req),
            raw_res,
        }
    }
}

/// Logs an exchange that ends while it still waits for the upstream: the client left or the proxy
/// stopped. Without this it would leave no trace, although the request may have been sent.
pub struct Waiting(Option<Arc<Exchange>>);

impl Waiting {
    pub fn new(exchange: Option<Arc<Exchange>>) -> Self {
        Self(exchange)
    }

    /// The upstream answered or failed.
    pub fn done(mut self) {
        self.0 = None;
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Some(exchange) = &self.0 {
            exchange.add_error("No response: the client left or the proxy stopped first");
            exchange.finish();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).to_string(),
            )
        })
        .collect()
}

pub fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn header_mime(headers: &[(String, String)]) -> String {
    header_value(headers, "content-type")
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_lowercase()
        })
        .unwrap_or_default()
}

fn mime_of(headers: &HeaderMap) -> String {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_lowercase()
        })
        .unwrap_or_default()
}

/// Binary media whose response bodies are not worth storing for security review.
/// SVG is kept on purpose: it can carry script.
pub fn is_media_mime(mime: &str) -> bool {
    if mime == "image/svg+xml" {
        return false;
    }
    [
        "image/",
        "video/",
        "audio/",
        "font/",
        "application/font",
        "application/x-font",
    ]
    .iter()
    .any(|p| mime.starts_with(p))
        || matches!(
            mime,
            "application/vnd.ms-fontobject"
                | "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-7z-compressed"
                | "application/x-rar-compressed"
                | "application/vnd.rar"
                | "application/x-tar"
                | "application/wasm"
        )
}

pub fn version_str(version: Version) -> String {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_string()
}

/// `(host, path-with-query)` of an absolute URL.
pub fn split_url(url: &str) -> (String, String) {
    match url::Url::parse(url) {
        Ok(u) => {
            let mut path = u.path().to_string();
            if let Some(q) = u.query() {
                path.push('?');
                path.push_str(q);
            }
            (u.host_str().unwrap_or_default().to_lowercase(), path)
        }
        Err(_) => (String::new(), url.to_string()),
    }
}

fn render_request(meta: &ExchangeMeta, host: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let version = if meta.req_version.is_empty() {
        "HTTP/1.1"
    } else {
        meta.req_version.as_str()
    };
    let target = if meta.method == "CONNECT" {
        meta.url.as_str()
    } else {
        path
    };
    let mut out = format!("{} {} {}\r\n", meta.method, target, version);
    if header_value(&meta.req_headers, "host").is_none() && !host.is_empty() {
        let authority = url::Url::parse(&meta.url)
            .ok()
            .map(|u| match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
            .unwrap_or_else(|| host.to_string());
        out.push_str(&format!("host: {authority}\r\n"));
    }
    for (k, v) in &meta.req_headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn render_response(
    version: &str,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let reason = StatusCode::from_u16(status)
        .ok()
        .and_then(|v| v.canonical_reason())
        .unwrap_or_default();
    let version = if version.is_empty() {
        "HTTP/1.1"
    } else {
        version
    };
    let mut out = format!("{version} {status} {reason}\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Decode a content-encoded body. A truncated or corrupt stream keeps whatever decoded.
/// Returns the (capped) body and whether decoding output was cut at `cap`.
async fn decode_body(encoding: &str, data: Vec<u8>, cap: usize) -> (Vec<u8>, bool) {
    let encoding = encoding.trim().to_lowercase();
    let reader = &data[..];
    let mut decoder: Box<dyn AsyncRead + Send + Unpin + '_> = match encoding.as_str() {
        "gzip" | "x-gzip" => Box::new(GzipDecoder::new(reader)),
        "deflate" => Box::new(DeflateDecoder::new(reader)),
        "br" => Box::new(BrotliDecoder::new(reader)),
        "zstd" => Box::new(ZstdDecoder::new(reader)),
        _ => return (data, false),
    };
    let mut out = Vec::new();
    // On the heap: in the future itself, it would take 16 kB for every exchange that waits.
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match decoder.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(out.len());
                out.extend_from_slice(&buf[..n.min(room)]);
                if n > room {
                    return (out, true);
                }
            }
        }
    }
    (out, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_caps_and_counts() {
        let mut c = BodyCapture::new(4, true);
        c.push(b"abc");
        c.push(b"defg");
        assert_eq!(c.data, b"abcd");
        assert_eq!(c.total, 7);
        assert!(c.truncated);

        let mut c = BodyCapture::new(4, false);
        c.push(b"abcdef");
        assert!(c.data.is_empty());
        assert_eq!(c.total, 6);
        assert!(!c.truncated);
    }

    #[test]
    fn duration_leaves_out_the_wait_for_the_log() {
        let dir = std::env::temp_dir().join(format!("proxyfor-duration-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Store::open(&dir).unwrap());
        let other = rusqlite::Connection::open(dir.join(crate::db::DB_FILE)).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        // The first one keeps the writer busy, the second one waits in the queue
        for _ in 0..2 {
            let meta = ExchangeMeta::default();
            Exchange::new(store.clone(), CaptureLimits::default(), meta).finish();
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        other.execute_batch("COMMIT").unwrap();
        store.close().unwrap();
        let entries = crate::store::read_index(&dir).unwrap();
        let ms: Vec<_> = entries.iter().filter_map(|e| e.ms).collect();
        assert!(ms.len() == 2 && ms.iter().all(|ms| *ms < 200), "{ms:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_mimes() {
        assert!(is_media_mime("image/png"));
        assert!(is_media_mime("font/woff2"));
        assert!(is_media_mime("application/pdf"));
        assert!(!is_media_mime("image/svg+xml"));
        assert!(!is_media_mime("application/json"));
        assert!(!is_media_mime("text/html"));
    }

    #[test]
    fn url_split() {
        assert_eq!(
            split_url("https://API.a.test:8443/x/y?q=1"),
            ("api.a.test".into(), "/x/y?q=1".into())
        );
    }
}
