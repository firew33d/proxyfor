# proxyfor (headless fork)

A small headless HTTP(S)/WS(S) proxy that logs traffic to a compact SQLite file, plus a CLI to query
that log. Built for AI security agents (e.g. [Cleave](https://github.com/firew33d/Cleave)) that need
Burp-style proxy history without running Burp.

Forked from [sigoden/proxyfor](https://github.com/sigoden/proxyfor). The TUI and WebUI are gone;
the HTTPS interception core and the CA are kept.

- One small native binary. In testing it used about 4 MB of RAM idle and about 17 MB after
  200 HTTPS requests.
- Logs to one SQLite file. Every distinct body is stored once, compressed: a real 28 GB log of
  360,000 exchanges takes 0.7 GB. `log export` writes raw `.req`/`.res` files to use as evidence.
- IDs survive restarts, and queries work while the proxy is stopped.
- Scope file: only in-scope hosts are logged. With `--enforce-scope`, out-of-scope hosts are
  also refused (403), so an agent can't reach them through the proxy.
- Agent tagging: each exchange records which agent sent it.
- Upstream TLS is not verified by default, so self-signed and lab targets work
  (`--verify-upstream` turns verification back on).

## Install

Prebuilt binaries for macOS, Linux and Windows are on the
[Releases](https://github.com/firew33d/proxyfor/releases) page, each with a `.sha256` checksum.
[Cleave](https://github.com/firew33d/Cleave) installs the right one with `cleave install proxyfor`.

From source:

```sh
cargo install --git https://github.com/firew33d/proxyfor proxyfor
```

Releases are built by `.github/workflows/release.yaml` when a `vX.Y.Z` tag is pushed.

## Run the proxy

```sh
proxyfor serve -l 127.0.0.1:8080 -d ./proxy -s scope.txt
```

| Flag | Meaning |
|---|---|
| `-d, --log-dir DIR` | Where to log (`$PROXYFOR_LOG_DIR`). Without it nothing is logged. |
| `--log-format FORMAT` | `auto` (default), `sqlite` or `files` (`$PROXYFOR_LOG_FORMAT`). See [Log formats](#log-formats). |
| `-s, --scope-file FILE` | Only log matching hosts (see below). `--log-all` overrides. |
| `--enforce-scope` | Refuse hosts outside the scope file with a 403. Needs `-s`. |
| `--max-body BYTES` | Max stored bytes per body. Default 2 MiB. Clients always get the full body. |
| `--log-media` | Also store image/video/audio/font/archive response bodies (skipped by default). |
| `--verify-upstream` | Verify upstream TLS certificates. |
| `--agent-header NAME` | Header carrying the agent tag. Default `x-cleave-agent`. |
| `[URL]` | Reverse-proxy mode: forward every request to this server. |

Scope file, one pattern per line:

```text
acme.com          # exact host
*.acme.com        # any subdomain
!cdn.acme.com     # exclusion, wins over includes
```

### Enforcing scope

With `--enforce-scope`, a request to a host outside the scope file never leaves the proxy:

- Plain HTTP gets `403` with an `x-proxyfor-blocked: out-of-scope` header.
- An HTTPS (or other) `CONNECT` tunnel is refused with `403` before any upstream connection, so
  the client sees a failed tunnel.
- Each refusal is appended to `<log-dir>/blocked.jsonl` (`ts`, `agent`, `method`, `host`, `url`).
  It is kept apart from the traffic log, so `log` queries only show real traffic.

Hosts are matched by name, exactly as written in the request. An IP address is only allowed if it is
listed. Enforcement covers only traffic sent through the proxy. Clients that ignore
`HTTP(S)_PROXY`, raw sockets, DNS lookups and hosts in `NO_PROXY` are not seen. The proxy also does
not check where an in-scope name resolves to.

`--log-all` still decides logging: `-s scope.txt --enforce-scope --log-all` blocks out-of-scope
hosts and logs every allowed request.

### Agent tags

An exchange is tagged with, in order of precedence:

1. the `X-Cleave-Agent: <id>` request header (removed before forwarding), or
2. the username of the proxy URL, e.g. `curl -x http://explorer-1:x@127.0.0.1:8080 …`. For
   HTTPS this comes from the CONNECT tunnel and applies to every request inside it.

### Trusting the CA

HTTPS clients must trust the proxyfor CA, which is created on first use in `~/.proxyfor`
(`$PROXYFOR_HOME` overrides):

```sh
proxyfor ca export -o proxyfor-ca.pem        # PEM
proxyfor ca export --der -o proxyfor-ca.der  # DER
curl --cacert proxyfor-ca.pem -x http://127.0.0.1:8080 https://acme.com/
```

Devices can also get the certificate by browsing to <http://proxyfor.local> through the proxy.

## Query the log

Every `log` command reads `-d DIR` (`$PROXYFOR_LOG_DIR`, default `./proxy`). `list`, `search`, `hosts`
and `endpoints` print JSON lines, or short rows with `--text`. `list` shows the newest 50 exchanges and
`search` the newest 20 matches; `-n` changes that. Notes and warnings go to stderr.

```sh
proxyfor log list --host '*.acme.com' --status 4xx --since 10m      # recent matching exchanges
proxyfor log list --agent explorer-1 --method POST --text
proxyfor log search 'api_key' --in res                              # search raw req/res/ws
proxyfor log search -E 'role"?\s*:\s*"admin' --host api.acme.com
proxyfor log show 123 --md                                          # one exchange in full
proxyfor log curl 123 --proxy http://127.0.0.1:8080                 # replay as curl
proxyfor log raw 123 --part res --body | jq .                       # exact stored bytes, for pipes
proxyfor log export 123 124 -o evidence/                            # 000123.req, 000123.res, ...
proxyfor log hosts --text                                           # hosts seen
proxyfor log endpoints --host api.acme.com --text                   # method + path + params
```

Filters for `list`, `search`, `hosts` and `endpoints`:

| Filter | Example |
|---|---|
| `--host` | `--host 'api.acme.com,*.acme.io'` |
| `--path` | `--path /admin` or `--path '/^\/api\/v[0-9]+/'` |
| `--method` | `--method POST,PUT` |
| `--status` | `--status 200`, `4xx`, `500-599` |
| `--mime` | `--mime application/json` |
| `--agent` | `--agent 'explorer-*'` |
| `--since` | `--since 30m`, or an RFC 3339 time |
| `--after-id` | `--after-id 120` (only newer exchanges) |
| `--param` | `--param redirect_uri` (query-string parameter present) |
| `--errors` | only exchanges that failed |

## Log formats

A new log folder uses SQLite. A folder that already holds a file log keeps the file format, so
nothing changes for it until you import it. All `log` commands work on both.

One proxy (or import) writes to a folder at a time. A second one waits a few seconds, in case the
first is just stopping, and then refuses to start.

**SQLite**, one database plus its temporary `-wal` and `-shm` files while in use:

```text
proxy/traffic.db
  exchange   one row per exchange (id, ts, ms, agent, method, url, host, path, status, req_mime,
             res_mime, req_size, res_size, *_truncated, res_skipped, ws, error)
  raw        request and response heads (start line, headers), and the ids of their bodies
  body       distinct bodies, zstd-compressed, with their SHA-256
  ws         websocket messages, one JSON object per row
```

**Files** (`--log-format files`), readable with any tool, but every body is stored in full:

```text
proxy/
  index.jsonl      one JSON object per exchange, with the same fields as above
  raw/000123.req   raw request: request line, headers, body
  raw/000123.res   raw response: status line, headers, decoded body
  raw/000123.ws    websocket messages, one JSON object per line
```

To convert a file log, stop its proxy, import, and start the proxy again:

```sh
proxyfor log -d ./proxy import --from ./proxy     # or another folder after -d
```

The import compares every exchange and raw file with the copy, and only a complete match gets the
name `traffic.db`. The old files are never changed. Delete them yourself when nothing links to them
any more. An import can be repeated: it adds what is missing, or changes nothing if anything differs.

From then on, new exchanges are only in the database: there is no `raw/000142.req` for them, use
`log export`. Never start a proxyfor older than this format in that folder. It would go on with the
files and give ids a second time.

To go back to files, stop the proxy and write them to a new folder:

```sh
mkdir -p ./files/raw
proxyfor log -d ./proxy list -n 1000000000 > ./files/index.jsonl
jq .id ./files/index.jsonl | xargs proxyfor log -d ./proxy export -o ./files/raw > /dev/null
```

Copy a SQLite log with `proxyfor log backup -o FILE`; `log -d FILE` reads the copy. Plain file
copies of a database that a proxy is writing to can be incomplete.

One background thread writes the log, so a slow disk does not slow down the proxied traffic. A normal
stop (Ctrl-C, SIGTERM) loses nothing: open streams are stored as far as they came, and a request
without a response is stored with an error. `kill -9` or a power cut does not damage the log, but
costs the exchanges that were still waiting: usually none or a few.

While another program locks the database or the disk is full, exchanges wait in memory and are
written later; `proxyfor.log` says so. Once 128 MB wait, new in-scope requests are held back. After
30 seconds they are answered with 503 and not sent, because they could not be logged.

Response bodies are stored decoded (gzip/br/deflate/zstd removed), but the headers stay exactly as
received. Failed CONNECT tunnels are logged too, for example when a client rejects the CA or pins
certificates.

## License

MIT OR Apache-2.0, as upstream. See `LICENSE-MIT` and `LICENSE-APACHE`.
