//! Read side of the traffic log, behind `proxyfor log …`. Works on the log folder only, so it needs
//! no running proxy. Output is JSON lines by default (one object per line), or short text rows.

use crate::{
    db::{DbReader, Prefilter, DB_FILE},
    regex_filter::RegexFilter,
    scope::host_matches,
    store::{IndexEntry, LogReader, Part},
};

use anyhow::{anyhow, bail, Context, Result};
use fancy_regex::Regex;
use memchr::memmem;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime, UtcOffset};

/// Filters shared by `list`, `search`, `hosts` and `endpoints`. Every set filter must match.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    /// Host globs, comma separated: `api.acme.com,*.acme.com`.
    pub host: Option<String>,
    /// Substring of path+query (case-insensitive), or `/regex/`.
    pub path: Option<String>,
    /// Methods, comma separated.
    pub method: Option<String>,
    /// `200`, `4xx`, `500-599`, comma separated.
    pub status: Option<String>,
    /// Response MIME prefix, e.g. `application/json` or `text/`.
    pub mime: Option<String>,
    /// Agent tag glob.
    pub agent: Option<String>,
    /// `30s`, `10m`, `2h`, `1d` ago, or an RFC 3339 time.
    pub since: Option<String>,
    /// Only ids greater than this.
    pub after_id: Option<u64>,
    /// Query-string parameter name that must be present.
    pub param: Option<String>,
    /// Only exchanges that recorded an error.
    pub errors: bool,
}

struct CompiledFilter {
    hosts: Vec<String>,
    path: Option<TextMatcher>,
    methods: Vec<String>,
    statuses: Vec<(u16, u16)>,
    mime: Option<String>,
    agent: Option<String>,
    since: Option<OffsetDateTime>,
    after_id: Option<u64>,
    param: Option<String>,
    errors: bool,
}

impl Filter {
    fn compile(&self) -> Result<CompiledFilter> {
        let list = |v: &Option<String>| -> Vec<String> {
            v.as_deref()
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let statuses = list(&self.status)
            .iter()
            .map(|s| parse_status(s))
            .collect::<Result<Vec<_>>>()?;
        let path = match &self.path {
            Some(p) => Some(
                match p.strip_prefix('/').and_then(|v| v.strip_suffix('/')) {
                    Some(re) if !re.is_empty() => TextMatcher::regex(re, true)?,
                    _ => TextMatcher::plain(p, true),
                },
            ),
            None => None,
        };
        let since = match &self.since {
            Some(v) => Some(parse_since(v)?),
            None => None,
        };
        Ok(CompiledFilter {
            hosts: list(&self.host),
            path,
            methods: list(&self.method),
            statuses,
            mime: self.mime.as_ref().map(|v| v.to_lowercase()),
            agent: self.agent.clone(),
            since,
            after_id: self.after_id,
            param: self.param.clone(),
            errors: self.errors,
        })
    }
}

impl CompiledFilter {
    /// The part of the filter SQLite can apply. Never stricter than [`CompiledFilter::matches`].
    fn prefilter(&self) -> Prefilter {
        Prefilter {
            after_id: self.after_id,
            since: self.since.and_then(|since| {
                let since = since.to_offset(UtcOffset::UTC).format(&Rfc3339).ok()?;
                since.get(..19).map(str::to_string)
            }),
            methods: self.methods.clone(),
            statuses: self.statuses.clone(),
            errors: self.errors,
        }
    }

    fn matches(&self, e: &IndexEntry) -> bool {
        if !self.hosts.is_empty() && !self.hosts.iter().any(|p| host_matches(p, &e.host)) {
            return false;
        }
        if let Some(m) = &self.path {
            if m.find(&e.path).is_none() {
                return false;
            }
        }
        if !self.methods.is_empty()
            && !self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&e.method))
        {
            return false;
        }
        if !self.statuses.is_empty() {
            let Some(status) = e.status else { return false };
            if !self
                .statuses
                .iter()
                .any(|(lo, hi)| (*lo..=*hi).contains(&status))
            {
                return false;
            }
        }
        if let Some(mime) = &self.mime {
            if !e.res_mime.starts_with(mime.as_str()) {
                return false;
            }
        }
        if let Some(agent) = &self.agent {
            match &e.agent {
                Some(a) if host_matches(&agent.to_lowercase(), &a.to_lowercase()) => {}
                _ => return false,
            }
        }
        if let Some(since) = self.since {
            match OffsetDateTime::parse(&e.ts, &Rfc3339) {
                Ok(ts) if ts >= since => {}
                _ => return false,
            }
        }
        if let Some(after) = self.after_id {
            if e.id <= after {
                return false;
            }
        }
        if let Some(param) = &self.param {
            let has = url::Url::parse(&e.url)
                .map(|u| u.query_pairs().any(|(k, _)| k == param.as_str()))
                .unwrap_or(false);
            if !has {
                return false;
            }
        }
        !(self.errors && e.error.is_none())
    }
}

fn parse_status(s: &str) -> Result<(u16, u16)> {
    let bad = || anyhow!("Invalid status filter '{s}' (use 200, 4xx or 400-499)");
    if let Some(class) = s.strip_suffix("xx") {
        let c: u16 = class.parse().map_err(|_| bad())?;
        return Ok((c * 100, c * 100 + 99));
    }
    if let Some((lo, hi)) = s.split_once('-') {
        return Ok((
            lo.parse().map_err(|_| bad())?,
            hi.parse().map_err(|_| bad())?,
        ));
    }
    let v: u16 = s.parse().map_err(|_| bad())?;
    Ok((v, v))
}

fn parse_since(v: &str) -> Result<OffsetDateTime> {
    if let Ok(ts) = OffsetDateTime::parse(v, &Rfc3339) {
        return Ok(ts);
    }
    let bad = || anyhow!("Invalid --since '{v}' (use 30s, 10m, 2h, 1d or an RFC 3339 time)");
    let (num, unit) = v.split_at(v.len().saturating_sub(1));
    let n: i64 = num.parse().map_err(|_| bad())?;
    let d = match unit {
        "s" => Duration::seconds(n),
        "m" => Duration::minutes(n),
        "h" => Duration::hours(n),
        "d" => Duration::days(n),
        _ => return Err(bad()),
    };
    Ok(OffsetDateTime::now_utc() - d)
}

/// Plain (substring) or regex matcher over text.
pub enum TextMatcher {
    Plain { needle: String, ignore_case: bool },
    Regex(Regex),
}

impl TextMatcher {
    pub fn plain(needle: &str, ignore_case: bool) -> Self {
        let needle = if ignore_case {
            needle.to_ascii_lowercase()
        } else {
            needle.to_string()
        };
        Self::Plain {
            needle,
            ignore_case,
        }
    }

    pub fn regex(pattern: &str, ignore_case: bool) -> Result<Self> {
        let pattern = if ignore_case {
            format!("(?i){pattern}")
        } else {
            pattern.to_string()
        };
        Ok(Self::Regex(
            Regex::new(&pattern).with_context(|| format!("Invalid regex '{pattern}'"))?,
        ))
    }

    /// Byte range of the first match at or after `from`.
    fn find_at(&self, text: &str, from: usize) -> Option<(usize, usize)> {
        match self {
            TextMatcher::Plain {
                needle,
                ignore_case,
            } => {
                if needle.is_empty() {
                    return None;
                }
                let pos = if *ignore_case {
                    // ASCII lowercasing keeps byte offsets identical.
                    text[from..].to_ascii_lowercase().find(needle.as_str())
                } else {
                    text[from..].find(needle.as_str())
                }?;
                Some((from + pos, from + pos + needle.len()))
            }
            TextMatcher::Regex(re) => re
                .find_from_pos(text, from)
                .ok()
                .flatten()
                .filter(|m| m.end() > m.start())
                .map(|m| (m.start(), m.end())),
        }
    }

    fn find(&self, text: &str) -> Option<(usize, usize)> {
        self.find_at(text, 0)
    }

    /// Whether plain text can be in `data`, without turning binary data into text first, which is
    /// slow. That conversion only puts U+FFFD where bytes are invalid, so any other text it
    /// contains is in the bytes too.
    fn in_bytes(&self, data: &[u8]) -> bool {
        match self {
            TextMatcher::Plain { needle, .. } if needle.is_empty() => false,
            TextMatcher::Plain { needle, .. } if needle.contains('\u{fffd}') => {
                self.find(&String::from_utf8_lossy(data)).is_some()
            }
            TextMatcher::Plain {
                needle,
                ignore_case: true,
            } => memmem::find(&data.to_ascii_lowercase(), needle.as_bytes()).is_some(),
            TextMatcher::Plain { needle, .. } => memmem::find(data, needle.as_bytes()).is_some(),
            TextMatcher::Regex(_) => true,
        }
    }
}

pub struct LogDir {
    dir: PathBuf,
}

impl LogDir {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
        }
    }

    fn open(&self) -> Result<LogReader> {
        LogReader::open(&self.dir)
    }

    fn entry(&self, log: &LogReader, id: u64) -> Result<IndexEntry> {
        log.entry(id)?
            .ok_or_else(|| anyhow!("No exchange with id {id}"))
    }

    /// Call `f` for every matching exchange, oldest first.
    fn for_each(&self, filter: &Filter, mut f: impl FnMut(IndexEntry)) -> Result<()> {
        let filter = filter.compile()?;
        self.open()?.for_each(&filter.prefilter(), false, &mut |e| {
            if filter.matches(&e) {
                f(e);
            }
            Ok(true)
        })
    }

    /// The most recent `limit` matching exchanges, oldest first.
    pub fn list(&self, filter: &Filter, limit: usize, text: bool) -> Result<String> {
        let filter = filter.compile()?;
        let mut lines: Vec<String> = vec![];
        self.open()?.for_each(&filter.prefilter(), true, &mut |e| {
            if lines.len() < limit && filter.matches(&e) {
                lines.push(if text {
                    entry_line(&e)
                } else {
                    to_json_line(&e)
                });
            }
            Ok(lines.len() < limit)
        })?;
        lines.reverse();
        Ok(lines.join("\n"))
    }

    /// [`LogDir::search_newest`] without the note about older exchanges.
    pub fn search(&self, pattern: &str, opts: &SearchOptions, filter: &Filter) -> Result<String> {
        Ok(self.search_newest(pattern, opts, filter)?.0)
    }

    /// Search raw requests/responses. Scans newest first, returns up to `limit` exchanges
    /// (oldest first), each with up to `max_hits` snippets per part. Also returns whether it stopped
    /// at `limit` before it had seen every exchange.
    pub fn search_newest(
        &self,
        pattern: &str,
        opts: &SearchOptions,
        filter: &Filter,
    ) -> Result<(String, bool)> {
        let matcher = if opts.regex {
            TextMatcher::regex(pattern, opts.ignore_case)?
        } else {
            TextMatcher::plain(pattern, opts.ignore_case)
        };
        let parts: &[Part] = match opts.part.as_str() {
            "req" => &[Part::Req],
            "res" => &[Part::Res],
            "ws" => &[Part::Ws],
            "all" | "both" | "" => &Part::ALL,
            other => bail!("Invalid --in '{other}' (use req, res, ws or all)"),
        };
        let mut results = vec![];
        let mut stopped = false;
        let filter = filter.compile()?;
        let log = self.open()?;
        let mut bodies = BodyMatches::new(&matcher);
        log.for_each(&filter.prefilter(), true, &mut |e| {
            if !filter.matches(&e) {
                return Ok(true);
            }
            if results.len() >= opts.limit {
                stopped = true;
                return Ok(false);
            }
            let mut hits = vec![];
            for part in parts {
                let data = match &log {
                    LogReader::Db(db) => bodies.candidate(db, e.id, *part, &matcher)?,
                    LogReader::Files(_) => log.raw(e.id, *part)?,
                };
                let Some(data) = data else {
                    continue;
                };
                let text = String::from_utf8_lossy(&data);
                let mut from = 0;
                let mut n = 0;
                while n < opts.max_hits {
                    let Some((s, end)) = matcher.find_at(&text, from) else {
                        break;
                    };
                    hits.push(json!({
                        "in": part.ext(),
                        "at": s,
                        "snippet": snippet(&text, s, end, opts.context),
                    }));
                    from = end;
                    n += 1;
                }
            }
            if !hits.is_empty() {
                results.push((e, hits));
            }
            Ok(true)
        })?;
        results.reverse();
        let lines: Vec<String> = results
            .into_iter()
            .map(|(e, hits)| {
                if opts.text {
                    let mut out = entry_line(&e);
                    for h in hits {
                        out.push_str(&format!(
                            "\n    [{}] {}",
                            h["in"].as_str().unwrap_or_default(),
                            h["snippet"].as_str().unwrap_or_default().replace('\n', "⏎")
                        ));
                    }
                    out
                } else {
                    json!({
                        "id": e.id,
                        "method": e.method,
                        "url": e.url,
                        "status": e.status,
                        "agent": e.agent,
                        "hits": hits,
                    })
                    .to_string()
                }
            })
            .collect();
        Ok((lines.join("\n"), stopped))
    }

    /// What is missing in the stored bytes of these exchanges, one line each.
    pub fn gaps(&self, ids: &[u64], parts: &[Part]) -> Result<Vec<String>> {
        let entries: Vec<IndexEntry> = match self.open()? {
            LogReader::Db(db) => ids
                .iter()
                .filter_map(|id| db.entry(*id).transpose())
                .collect::<Result<_>>()?,
            LogReader::Files(dir) => crate::store::read_index(&dir)?
                .into_iter()
                .filter(|e| ids.contains(&e.id))
                .collect(),
        };
        let mut out = vec![];
        for e in entries {
            if e.req_truncated && parts.contains(&Part::Req) {
                out.push(format!(
                    "id {}: the stored request body is cut (serve --max-body)",
                    e.id
                ));
            }
            if e.res_truncated && parts.contains(&Part::Res) {
                out.push(format!(
                    "id {}: the stored response body is cut (serve --max-body)",
                    e.id
                ));
            }
            if let Some(why) = e.res_skipped.filter(|_| parts.contains(&Part::Res)) {
                out.push(format!(
                    "id {}: the response body was not stored ({why}; serve --log-media)",
                    e.id
                ));
            }
        }
        Ok(out)
    }

    /// One exchange in full. Bodies are cut at `max_body` bytes unless `max_body` is 0.
    pub fn show(&self, id: u64, part: &str, max_body: usize, md: bool) -> Result<String> {
        if !matches!(part, "req" | "res" | "ws" | "all" | "both") {
            bail!("Invalid --part '{part}' (use req, res, ws or all)");
        }
        let log = self.open()?;
        let e = self.entry(&log, id)?;
        let want = |p: &str| part == "all" || part == "both" || part == p;
        let req = if want("req") {
            log.raw(id, Part::Req)?.map(|d| render_raw(&d, max_body))
        } else {
            None
        };
        let res = if want("res") {
            log.raw(id, Part::Res)?.map(|d| render_raw(&d, max_body))
        } else {
            None
        };
        let ws: Vec<Value> = if e.ws && want("ws") {
            log.raw(id, Part::Ws)?
                .map(|d| {
                    String::from_utf8_lossy(&d)
                        .lines()
                        .filter_map(|l| serde_json::from_str(l).ok())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            vec![]
        };
        let mut files = Map::new();
        for part in Part::ALL {
            if let Some(path) = log.file(id, part) {
                files.insert(part.ext().into(), json!(path.display().to_string()));
            }
        }
        // SQLite has no files to point at: say how to get them instead.
        let export = matches!(log, LogReader::Db(_))
            .then(|| format!("{} export {id} -o DIR", self.command()));

        if md {
            let mut out = format!("# {} {} {}\n\n", e.id, e.method, e.url,);
            out.push_str(&format!(
                "status: {} · {} · {}ms{}{}\n",
                e.status
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                e.ts,
                e.ms.unwrap_or_default(),
                e.agent
                    .as_ref()
                    .map(|a| format!(" · agent: {a}"))
                    .unwrap_or_default(),
                e.res_skipped
                    .as_ref()
                    .map(|s| format!(" · response body not stored ({s})"))
                    .unwrap_or_default(),
            ));
            if let Some(err) = &e.error {
                out.push_str(&format!("\nerror:\n```\n{err}\n```\n"));
            }
            if let Some(req) = req {
                out.push_str(&format!(
                    "\n## Request\n\n```http\n{}\n```\n",
                    req.trim_end()
                ));
            }
            if let Some(res) = res {
                out.push_str(&format!(
                    "\n## Response\n\n```http\n{}\n```\n",
                    res.trim_end()
                ));
            }
            if !ws.is_empty() {
                out.push_str(&format!("\n## WebSocket messages ({})\n\n", ws.len()));
                for m in &ws {
                    out.push_str(&format!(
                        "- {} {}: {}\n",
                        m["dir"].as_str().unwrap_or("-"),
                        m["type"].as_str().unwrap_or("-"),
                        m["data"].as_str().unwrap_or_default()
                    ));
                }
            }
            if !files.is_empty() {
                out.push_str("\nfiles:\n");
                for (k, v) in &files {
                    out.push_str(&format!("- {k}: {}\n", v.as_str().unwrap_or_default()));
                }
            }
            if let Some(export) = export {
                out.push_str(&format!("\nas files: `{export}`\n"));
            }
            return Ok(out);
        }

        let mut value = json!({ "entry": e, "files": files });
        if let Some(export) = export {
            value["export"] = json!(export);
        }
        if let Some(req) = req {
            value["request"] = json!(req);
        }
        if let Some(res) = res {
            value["response"] = json!(res);
        }
        if !ws.is_empty() {
            value["ws"] = json!(ws);
        }
        Ok(serde_json::to_string_pretty(&value)?)
    }

    /// `proxyfor log -d DIR`, quoted for a shell.
    fn command(&self) -> String {
        format!(
            "proxyfor log -d {}",
            shell_words::quote(&self.dir.display().to_string())
        )
    }

    /// The exact stored bytes of one part, optionally without the head.
    pub fn raw(&self, id: u64, part: Part, body_only: bool) -> Result<Vec<u8>> {
        let mut data = self
            .open()?
            .raw(id, part)?
            .ok_or_else(|| anyhow!("Nothing stored for {} of id {id}", part.ext()))?;
        if body_only && part != Part::Ws {
            let body = split_head(&data).1.len();
            data.drain(..data.len() - body);
        }
        Ok(data)
    }

    /// Write exchanges as `000142.req`, `.res` and `.ws` files into `out`. Never replaces a file
    /// that has other content.
    pub fn export(&self, ids: &[u64], out: &Path) -> Result<Vec<PathBuf>> {
        let log = self.open()?;
        fs::create_dir_all(out).with_context(|| format!("Failed to create '{}'", out.display()))?;
        let mut paths = vec![];
        for id in ids {
            let before = paths.len();
            for part in Part::ALL {
                let Some(data) = log.raw(*id, part)? else {
                    continue;
                };
                let path = crate::store::raw_path(out, *id, part.ext());
                if path.exists() {
                    if fs::read(&path)? != data {
                        bail!("'{}' exists with other content", path.display());
                    }
                } else {
                    fs::write(&path, data)
                        .with_context(|| format!("Failed to write '{}'", path.display()))?;
                }
                paths.push(path);
            }
            if paths.len() == before {
                bail!("No exchange with id {id}");
            }
        }
        Ok(paths)
    }

    /// Copy the SQLite log to one file, also while a proxy is writing to it.
    pub fn backup(&self, to: &Path) -> Result<()> {
        match self.open()? {
            LogReader::Db(db) => db.backup(to),
            LogReader::Files(_) => bail!(
                "'{}' has no SQLite log ({DB_FILE}); copy the folder instead",
                self.dir.display()
            ),
        }
    }

    /// The request as a curl command, optionally sent through a proxy.
    pub fn curl(&self, id: u64, proxy: Option<&str>) -> Result<String> {
        let log = self.open()?;
        let e = self.entry(&log, id)?;
        let data = log
            .raw(id, Part::Req)?
            .ok_or_else(|| anyhow!("No raw request stored for id {id}"))?;
        let (head, body) = split_head(&data);
        let head = String::from_utf8_lossy(head);
        let q = |v: &str| shell_words::quote(v).to_string();

        let mut out = format!("curl {}", q(&e.url));
        if e.method != "GET" || !body.is_empty() {
            out.push_str(&format!(" \\\n  -X {}", q(&e.method)));
        }
        let mut compressed = false;
        for line in head.lines().skip(1) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let lname = name.trim().to_lowercase();
            match lname.as_str() {
                "host" | "content-length" | "connection" | "proxy-connection"
                | "transfer-encoding" => continue,
                "accept-encoding" => {
                    compressed = true;
                    continue;
                }
                _ => {}
            }
            out.push_str(&format!(
                " \\\n  -H {}",
                q(&format!("{}: {}", name.trim(), value.trim()))
            ));
        }
        if compressed {
            out.push_str(" \\\n  --compressed");
        }
        if !body.is_empty() {
            match std::str::from_utf8(body) {
                Ok(text) => out.push_str(&format!(" \\\n  --data-raw {}", q(text))),
                Err(_) => out.push_str(&match log.file(id, Part::Req) {
                    Some(file) => format!(
                        " \\\n  --data-binary @<(tail -c {} {})",
                        body.len(),
                        q(&file.display().to_string())
                    ),
                    None => format!(
                        " \\\n  --data-binary @<({} raw {id} --part req --body)",
                        self.command()
                    ),
                }),
            }
            if e.req_truncated {
                out.push_str("\n# note: the stored request body was truncated");
            }
        }
        if let Some(proxy) = proxy {
            out.push_str(&format!(" \\\n  -x {} -k", q(proxy)));
        }
        Ok(out)
    }

    /// Hosts seen, busiest first.
    pub fn hosts(&self, filter: &Filter, text: bool) -> Result<String> {
        let mut map: BTreeMap<String, HostStats> = BTreeMap::new();
        self.for_each(filter, |e| {
            let v = map.entry(e.host.clone()).or_insert((
                0,
                BTreeMap::new(),
                BTreeMap::new(),
                e.id,
                e.id,
            ));
            v.0 += 1;
            *v.1.entry(e.method.clone()).or_default() += 1;
            *v.2.entry(status_class(e.status)).or_default() += 1;
            v.3 = v.3.min(e.id);
            v.4 = v.4.max(e.id);
        })?;
        let mut rows: Vec<_> = map.into_iter().collect();
        rows.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(&b.0)));
        let lines: Vec<String> = rows
            .into_iter()
            .map(|(host, (count, methods, statuses, first, last))| {
                if text {
                    format!(
                        "{count:>6}  {host}  {}  {}  ids {first}-{last}",
                        fmt_counts(&methods),
                        fmt_counts(&statuses)
                    )
                } else {
                    json!({"host": host, "count": count, "methods": methods, "statuses": statuses, "first_id": first, "last_id": last}).to_string()
                }
            })
            .collect();
        Ok(lines.join("\n"))
    }

    /// Distinct `METHOD host path` (query stripped), with counts and sample ids.
    pub fn endpoints(&self, filter: &Filter, text: bool) -> Result<String> {
        let mut map: BTreeMap<(String, String, String), EndpointStats> = BTreeMap::new();
        self.for_each(filter, |e| {
            let (path, query) = match e.path.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q.to_string())),
                None => (e.path.clone(), None),
            };
            let v = map
                .entry((e.host.clone(), path, e.method.clone()))
                .or_insert((0, BTreeMap::new(), vec![], vec![]));
            v.0 += 1;
            *v.1.entry(
                e.status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".into()),
            )
            .or_default() += 1;
            v.2.push(e.id);
            if let Some(q) = query {
                for pair in q.split('&') {
                    let name = pair.split('=').next().unwrap_or_default().to_string();
                    if !name.is_empty() && !v.3.contains(&name) {
                        v.3.push(name);
                    }
                }
            }
        })?;
        let lines: Vec<String> = map
            .into_iter()
            .map(|((host, path, method), (count, statuses, ids, params))| {
                let recent: Vec<u64> = ids.iter().rev().take(3).rev().cloned().collect();
                if text {
                    format!(
                        "{count:>5}  {method:<7} {host}{path}{}  {}  ids {}",
                        if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) },
                        fmt_counts(&statuses),
                        recent.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")
                    )
                } else {
                    json!({"method": method, "host": host, "path": path, "params": params, "count": count, "statuses": statuses, "recent_ids": recent}).to_string()
                }
            })
            .collect();
        Ok(lines.join("\n"))
    }
}

/// Which bodies of a SQLite log can match a search. One body can belong to thousands of exchanges;
/// this way it is unpacked and searched once when it doesn't match.
enum BodyMatches {
    /// Body id -> does it match on its own?
    Plain(HashMap<i64, bool>),
    Regex(Box<RegexFilter>),
    /// No shortcut: search every message in full.
    Off,
}

impl BodyMatches {
    fn new(matcher: &TextMatcher) -> Self {
        match matcher {
            // The head ends with a newline, so text without one is either in the head or in the
            // body. A regex can match across the two.
            TextMatcher::Plain { needle, .. } if needle.contains('\n') => Self::Off,
            TextMatcher::Plain { .. } => Self::Plain(HashMap::new()),
            TextMatcher::Regex(re) => {
                RegexFilter::new(re.as_str()).map_or(Self::Off, |f| Self::Regex(Box::new(f)))
            }
        }
    }

    /// The full text to search, or `None` when it certainly has no match.
    fn candidate(
        &mut self,
        db: &DbReader,
        id: u64,
        part: Part,
        matcher: &TextMatcher,
    ) -> Result<Option<Vec<u8>>> {
        if part == Part::Ws || matches!(self, Self::Off) {
            return db.raw(id, part);
        }
        let Some((head, body_id)) = db.head(id, part)? else {
            return Ok(None);
        };
        let known = match self {
            Self::Regex(filter) => return filter.candidate(db, head, body_id),
            Self::Plain(known) => known,
            Self::Off => unreachable!(),
        };
        let in_head = matcher.in_bytes(&head);
        let Some(body_id) = body_id else {
            return Ok(in_head.then_some(head));
        };
        if !in_head && known.get(&body_id) == Some(&false) {
            return Ok(None);
        }
        let body = db.body(body_id)?;
        let in_body = match known.get(&body_id) {
            Some(found) => *found,
            None => {
                let found = matcher.in_bytes(&body);
                known.insert(body_id, found);
                found
            }
        };
        Ok((in_head || in_body).then(|| [head, body].concat()))
    }
}

type Counts = BTreeMap<String, u64>;
/// count, methods, status classes, first id, last id
type HostStats = (u64, Counts, Counts, u64, u64);
/// count, statuses, ids, query parameter names
type EndpointStats = (u64, Counts, Vec<u64>, Vec<String>);

pub struct SearchOptions {
    pub regex: bool,
    pub ignore_case: bool,
    /// `req`, `res`, `ws` or `all`.
    pub part: String,
    pub limit: usize,
    pub max_hits: usize,
    /// Characters of context on each side of a hit.
    pub context: usize,
    pub text: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            regex: false,
            ignore_case: true,
            part: "all".into(),
            limit: 20,
            max_hits: 3,
            context: 60,
            text: false,
        }
    }
}

fn to_json_line<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn entry_line(e: &IndexEntry) -> String {
    let mut out = format!(
        "{:>6} {} {:<7} {} {}",
        e.id,
        e.ts.get(11..19).unwrap_or(&e.ts),
        e.method,
        e.status
            .map(|v| v.to_string())
            .unwrap_or_else(|| "---".into()),
        e.url
    );
    if !e.res_mime.is_empty() {
        out.push_str(&format!("  {}", e.res_mime));
    }
    out.push_str(&format!("  {}", fmt_size(e.res_size)));
    if let Some(a) = &e.agent {
        out.push_str(&format!("  [{a}]"));
    }
    if e.ws {
        out.push_str("  ws");
    }
    if e.error.is_some() {
        out.push_str("  !error");
    }
    out
}

fn fmt_size(n: u64) -> String {
    match n {
        n if n >= 1024 * 1024 => format!("{:.1}MB", n as f64 / 1048576.0),
        n if n >= 1024 => format!("{:.1}kB", n as f64 / 1024.0),
        n => format!("{n}B"),
    }
}

fn fmt_counts(map: &BTreeMap<String, u64>) -> String {
    map.iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn status_class(status: Option<u16>) -> String {
    match status {
        Some(s) => format!("{}xx", s / 100),
        None => "error".into(),
    }
}

fn split_head(data: &[u8]) -> (&[u8], &[u8]) {
    match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&data[..i], &data[i + 4..]),
        None => (data, &[]),
    }
}

/// Raw message as text: full headers, body cut at `max_body` (0 = no limit), binary summarised.
fn render_raw(data: &[u8], max_body: usize) -> String {
    let (head, body) = split_head(data);
    let mut out = String::from_utf8_lossy(head).replace("\r\n", "\n");
    out.push_str("\n\n");
    if body.is_empty() {
        return out;
    }
    let cut = if max_body == 0 {
        body.len()
    } else {
        body.len().min(max_body)
    };
    match std::str::from_utf8(&body[..cut]).or_else(|e| {
        // the cut may split a UTF-8 character
        std::str::from_utf8(&body[..e.valid_up_to()]).map_err(|_| e)
    }) {
        Ok(text) if !text.is_empty() || cut == 0 => {
            out.push_str(text);
            if text.len() < body.len() {
                out.push_str(&format!(
                    "\n…[{} more bytes not shown; use --full or --max-body]",
                    body.len() - text.len()
                ));
            }
        }
        _ => out.push_str(&format!("[binary body, {} bytes]", body.len())),
    }
    out
}

fn snippet(text: &str, start: usize, end: usize, context: usize) -> String {
    let mut s = start.saturating_sub(context);
    while !text.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = (end + context).min(text.len());
    while !text.is_char_boundary(e) {
        e += 1;
    }
    let mut out = String::new();
    if s > 0 {
        out.push('…');
    }
    out.push_str(&text[s..e]);
    if e < text.len() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        assert_eq!(parse_status("4xx").unwrap(), (400, 499));
        assert_eq!(parse_status("200").unwrap(), (200, 200));
        assert_eq!(parse_status("500-503").unwrap(), (500, 503));
        assert!(parse_status("abc").is_err());
    }

    #[test]
    fn raw_rendering() {
        let raw = b"HTTP/1.1 200 OK\r\na: b\r\n\r\nhello world";
        let out = render_raw(raw, 5);
        assert!(out.starts_with("HTTP/1.1 200 OK\na: b\n\nhello"));
        assert!(out.contains("6 more bytes"));
        let out = render_raw(b"HTTP/1.1 200 OK\r\n\r\n\xff\xfe\x00", 0);
        assert!(out.contains("[binary body, 3 bytes]"));
    }

    #[test]
    fn plain_matcher_ignores_case() {
        let m = TextMatcher::plain("TOKEN", true);
        assert_eq!(m.find("x-api-token: 1"), Some((6, 11)));
    }
}
