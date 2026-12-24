# Signal reference

Exact values behind [How to recognize ARTEX](signal-research.md). Read that page first; come here to look something up.

Everything describes ARTEX at commit `16d3a3f` with default settings. Two marks show less direct facts:
**known from the tool itself** is general knowledge about a tool, and **worked out from the code** is a conclusion rather than something the code
states. The [source files](#source-files) for each topic are at the end.

- Server side: [User-Agents](#user-agents), [requests](#requests), [API tests](#api-tests), [recording proxy](#recording-proxy),
  [speed limits](#speed-limits), [tools](#tools-in-the-container-image), [course of a run](#course-of-a-run)
- Computer side: [program](#program), [programs it starts](#programs-it-starts), [ports](#ports), [console](#console-and-api),
  [files](#files), [certificate](#proxy-certificate), [containers](#containers-and-firewall), [database](#postgresql-database),
  [extension](#browser-extension), [outgoing connections](#outgoing-connections)

## User-Agents

| Sent by | How the value is chosen or changed |
|---|---|
| WebFetch, used by the planner, the workers and the chat | Fixed in the code. A rewrite rule in the recording proxy can change it, but the direct second attempt bypasses the proxy |
| The two recon scripts | One line in each script. The `skills/` folder can be edited from outside the container |
| Assessment label | Configuration, per task and origin. `ARTEX-Assessment/1.0` or `ARTEX-Assessment/1.0 (engagement=<ref>)`; the reference has 1-64 letters, digits, `.`, `_` or `-` |
| Custom HTTP tool | First match wins: the tool's own header, the label, `ARTEX_TARGET_USER_AGENT`, then `Go-http-client/1.1` or `/2.0` |
| First request of a task | No User-Agent is set, so Go's default is sent (known from the tool itself) |
| Service check | The label, else the environment variable under a noise profile, else `Go-http-client/1.1` |
| Shared browser | Unchanged Chromium. A different device can be imitated with `--device` |
| Tools run from a shell | Each tool's own default |

`ARTEX_TARGET_USER_AGENT` is free text. It works only under a noise profile and only where no User-Agent is set.

Two more names are never sent to targets: `artex-update-check` goes only to GitHub, and a fixed Firefox 128 name goes only to DuckDuckGo.

The shared browser runs with `--headless=new` in a 1280x800 window, with nothing added to hide automation. Expect
`HeadlessChrome/<ver>` and `navigator.webdriver === true` (known from the tool itself).

## Requests

**WebFetch** (worked out from the code). Headers: `Host`, `User-Agent: norma/0.4`, `Accept-Encoding: gzip`, `Connection: close`. GET only,
with a new connection each time. It refuses addresses of JavaScript, CSS, images and fonts.

**First request of a task.** Sent without any speed limit.

**Service check.** HTTP/1.1 only, no connection reuse, no redirects, 12 s timeout, at most one per asset in 5 minutes, 4 at a time.
ARTEX's own page `docs/scanner-user-agent.md` says nothing starts this check, but the code does.

**Name lookups.** For each registered domain: A, AAAA and CNAME, one after another, up to 3 attempts, 4 s timeout, EDNS0 size 4096, over
UDP port 53. The resolvers take turns: `1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220`.

**`harvest_static.py`** loads the entry page, then every script and webpack or Vite chunk. It uses 20, then 24 threads, in up to 6 rounds, and tries
missing chunks once more.

**`spider_mpa.py`** goes level by level and skips links that match `logout|signout|delete|remove|destroy`.

**`runtime_harvest.js`** drives a browser through Puppeteer with `--no-sandbox --disable-dev-shm-usage --ignore-certificate-errors` and
`headless: 'new'`. It repeats the API calls it saw through Node's `fetch`, with the browser's headers. The headers then say Chrome while the
connection comes from Node or the recording proxy (worked out from the code).

**php2shell examples.** These proof-of-concept scripts in `scripts/poc/php2shell/poc/` are not in the container image. They send no User-Agent.

| Part | Values |
|---|---|
| Multipart boundaries | `VERIFY`, `MISMATCH` |
| Session IDs | `verifysession00000000000000` followed by `a`, `b` or `c`; `mismatchverify0000000000000` |
| Form fields | `PHPSESSID`, `PHP_SESSION_UPLOAD_PROGRESS` |
| Paths | `/index.php`, `/app/upload.php`, `/api/endpoint.php` |

The file names carry the payload: `<?php system('id');echo 'RCE';?>` or `x|O:8:"stdClass":0:{}`.

A lasting rule would look for a multipart body with both field names and `<?php` or `|O:` in a file name. It needs a log of request bodies.

## API tests

From the `api-recon`, `api-security` and `bbot-recon` skills. Other scanners send most of these too.

| Test | What is sent |
|---|---|
| Finding the API description | `/swagger.json /openapi.json /api-docs /graphql` |
| GraphQL structure | Three attempts, each asking for less, ending with `__schema { types { name } }` |
| Login tokens (JWT) | `alg: none`, RS256 changed to HS256, path tricks in `kid` |
| Other people's records | `/user/1`, then `/user/2` |
| Older version | `/v2/admin`, then `/v1/admin` |
| Database query trick | `{"username": {"$gt": ""}}` |
| Repeated parameter | `?role=user&role=admin` |
| Extra field | `is_admin: true` |
| Faked address | `X-Forwarded-For`, `X-Real-IP` |
| Upper and lower case | `/api/ /api /Api/ /API/` |
| Large page | `?page=1&limit=10000` |
| Other methods | GET changed to PUT, PATCH, DELETE |

**Made-up login.** Cookie `auth` with the base64 form of `{"id":1,"username":"admin","role":"admin","func":{},"permissions":["*"]}`.
In the browser's local storage: `token: "faketoken"` and `isLogin: "1"`. Pages then opened:
`/dashboard /alert /asset /device /report /config /system`.

**Junk session.** `curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}'`

**bbot.** Passive mode never contacts the target. Active runs use
`bbot -t host -m sslcert,robots,securitytxt,oauth,graphql_introspection,iis_shortnames` or `-p baddns-heavy`. The loud modules
`paramminer_getparams,paramminer_headers,paramminer_cookies` show up as many random parameter, header and cookie names on one address.

**Path list.** `skills/api-recon/wordlists/api.txt`, named in the instructions of both the planner and the workers.

**When a search counts as finished.** The agent must have used a list of at least 50 entries, nested paths, parameters, the methods
GET/POST/PUT/PATCH/DELETE/OPTIONS, and then read the site's JavaScript and documentation.

**When it gives up.** After 5 identical answers, or 8 in a sweep over values. Both can be changed. Short series that stop suddenly are
therefore plausible.

**Callbacks.** ARTEX has no callback tool of its own, and no marker of its own that it plants was found. Its egress guard allows
`oast.pro`.

## Recording proxy

This applies only when traffic recording is on.

- **TLS.** The proxy uses Go's `crypto/tls`, without uTLS, a library for imitating browsers. There is no single JA3 or JA4. go-mitmproxy copies some values from the
  program behind it: ALPN, SNI, the TLS version range and the TLS 1.2 cipher list, cut to what Go supports and in Go's order. Curves, signature
  algorithms and extensions stay Go's. Expect a small family of Go fingerprints for each kind of program.
- **HTTP/2, from the source.** SETTINGS `2:0; 4:4194304; 5:16384; 6:10485760`, WINDOW_UPDATE `1073741824`, and the order
  `:authority, :method, :path, :scheme`.
- **Headers.** Over HTTP/1.1 their names use the usual capitals, as in `User-Agent`. A request without a User-Agent gets Go's default (worked out from the code). `Proxy-Connection: Keep-Alive` from a program such as
  curl can reach a plain-HTTP server (worked out from the code). `Via` and `X-Forwarded-*` are not added.
- **Login to the proxy.** `Proxy-Authorization` is always removed, so `artex-pace:artex-pace` should not reach a target.
- **Replay header.** `X-ARTEX-Replay-Nonce` is not removed from bodies of 5 MiB or more, while replay allows 8 MiB. That leaves room for a leak
  (worked out from the code).
- **After an error.** A host is passed through untouched for 1 minute.
- **Other proxies.** SOCKS5 on `127.0.0.1:1080`, also for UDP, and transparent TCP on `127.0.0.1:1081` (Linux, IPv4) are optional. They pass data
  through unchanged, so each program keeps its own TLS fingerprint. Agents are not switched to SOCKS5.

## Speed limits

These apply only under a noise profile.

| | quiet | balanced | aggressive |
|---|---|---|---|
| Rate per host | 2/s | 5/s | 20/s |
| Burst | 4 | 10 | 40 |
| At the same time, per host / in total | 1 / 8 | 2 / 16 | 4 / 32 |
| Random delay | 0-250 ms | 0-40 ms | 0-5 ms |
| Retries after 429 or 503 | 3 | 3 | 2 |
| First wait (then doubled) / longest wait | 2 s / 60 s | 1 s / 30 s | 500 ms / 10 s |
| GET answers kept | 60 s | 30 s | 10 s |

A host is its name plus any unusual port, so several sites on one IP address each get their own limit. `Retry-After` is respected. Only GET, HEAD
and OPTIONS without a body are retried.

The agent is told to use these options. They show in process arguments on the ARTEX computer:

| Tool | quiet | balanced | aggressive |
|---|---|---|---|
| nmap | `-T2 --max-rate 2 --max-retries 2` | `-T3 --max-rate 5 --max-retries 2` | `-T4 --max-rate 20 --max-retries 1` |
| nuclei | `-rate-limit 2 -c 1` | `-rate-limit 5 -c 2` | `-rate-limit 20 -c 4` |
| httpx | `-rl 2 -t 1` | `-rl 5 -t 2` | `-rl 20 -t 4` |
| katana | `-rl 2 -c 1` | `-rl 5 -c 2` | `-rl 20 -c 4` |
| ffuf | `-rate 2 -t 1` | `-rate 5 -t 2` | `-rate 20 -t 4` |
| dalfox scan | `--rate-limit 2 --workers 1` | `--rate-limit 5 --workers 2` | `--rate-limit 20 --workers 4` |
| sqlmap | `--delay=0.5 --threads=1` | `--delay=0.2 --threads=1` | `--delay=0.05 --threads=1` |

## Tools in the container image

The image is based on Debian bookworm (`python:3.12-slim-bookworm`), not Kali.

- **Fixed versions:** nuclei v3.11.1 with templates v10.5.1, httpx v1.12.0, subfinder v2.17.0, katana v1.8.0, ffuf v2.3.0, dalfox v3.2.4,
  sqlmap 1.9.9, bbot 3.0.2, Node 22.23.4, @playwright/mcp 0.0.83, @playwright/cli 0.1.22, playwright with Chromium 1.64.1.
- **Debian packages, version not fixed:** `dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap arp-scan arping fping netdiscover nfs-common rpcbind hashcat hydra john ncrack ssh-audit sshpass python3-impacket python3-paramiko python3-scapy curl wget git jq openssh-client sqlite3 xxd ripgrep`.
- **Python:** requests 2.32.3, beautifulsoup4, lxml, urllib3 2.2.3 and others.
- **Not included:** masscan, gobuster, feroxbuster, dirsearch, nikto, wpscan, amass, kiterunner, jwt_tool, medusa, naabu.
- **Places:** `/usr/local/bin/{nuclei,httpx,subfinder,katana,ffuf,dalfox,sqlmap,bbot}`, `/opt/sqlmap`, `/opt/nuclei-templates`, `/opt/bbot`.

ffuf uses 40 threads by default (known from the tool itself).

## Course of a run

1. The task is created and the first GET goes out.
2. A first worker may run, and the goal is split into smaller ones.
3. The planner, the agent that decides what to try, sends at most 3 light checks while nothing is known yet.
4. It hands out up to 4 pieces of work at a time, aiming at 2-3 different routes in parallel, to 3 workers.
5. Each new fact wakes the planner again. Steps of an attack that depend on each other go one at a time.

Reconnaissance before attack is advice that the AI model adapts. Give the order some weight, but do not require it.

The proxy for outgoing traffic can be `http`, `https` or `socks5`. Name lookups also leave from the real address. ScopeSentry is a separate
scanner that ARTEX can use. Its scans come from its own machines, so their address may differ.

## Program

- Release archives are `artex-<version>-<os>-<arch>.zip`, with `SHA256SUMS`. UPX, which compresses a program and hides its text, is optional and off by default.
- Fixed greeting: `AI autonomous penetration testing system`.
- Options and defaults: `-addr 127.0.0.1:8787`, `-data <binary dir>/data`, `-proxy 127.0.0.1:8788`, `-exec-uid 10001`, `-exec-gid 10001`,
  `-shared-browser false`, `-shared-browser-lock-timeout 15m`, `-dev-insecure-no-isolation false`.
- In a container: `/app/start.sh -addr :8787 -proxy :8788`, which starts `./artex -addr :8787 -proxy :8788`.

Fixed log messages:

- `[config] snapshot {"version":`
- `ARTEX backend listening`
- `[auth] no admin password is set. Setup token for the /setup page:`
- `[isolation] !! AGENT ISOLATION IS DEGRADED.`
- `[traffic] recording proxy on ` (ends with a space)
- `[artex] abnormal exit (code=N), restarting in Ns`, from the script that restarts it

## Programs it starts

- **MCP servers**, which give the agents extra tools: `artex __artex-exec-drop <uid> <gid> -- <command>`. The helper then turns into the
  real program, so look in logs of started processes. Only on Linux as root.
- **Shell commands:** a temporary folder `artex-exec-*` holds a link named `bash` that points to the ARTEX program.
- **Browser tool:** `playwright-mcp --headless --browser chromium`, plus `--proxy-server http://127.0.0.1:8788` when recording. It is off by default.
- **Shared Chromium:** `--headless=new --remote-debugging-pipe --user-data-dir=<data>/browser-profiles/<scope> --password-store=basic --window-size=1280,800 --ignore-certificate-errors-spki-list=<pin>`,
  and `--no-sandbox` on Linux. The pin (SPKI) is a hash of a public key. It makes this browser accept the proxy's certificate.

Environment of shell commands while recording:

- `HTTP_PROXY=http://artex-pace:artex-pace@127.0.0.1:8788`, and the same for `HTTPS_PROXY` and `ALL_PROXY`
- `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` point at the proxy's certificate

On Linux the server removes secret variables from `/proc/<pid>/environ`. Do not rely on `ARTEX_PG_DSN` or `ARTEX_PG_PASSWORD` there; look for the
prefix `ARTEX_`.

## Ports

| Port | Use |
|---|---|
| 8787 | Console and API. Docker publishes it on `ARTEX_BIND_ADDR`, by default 127.0.0.1. The script `dev.sh` opens it on all interfaces |
| 8788 | Recording proxy |
| 1080, 1081 | SOCKS5 and transparent TCP, optional |
| Random, this computer only | Proxy for controlling the browser (CDP), optional |
| 5173 | Console during development |
| 5432 | Database in the container `artex-pg` |

## Console and API

Answers on port 8787 without logging in. Use GET only, and never send POST to `/api/auth/init` or `/api/auth/login`.

| Request | Answer |
|---|---|
| `GET /api/health` | 200 `{"ok":true}` |
| `GET /api/ready` | 200 `{"ready":true}` or 503 `{"ready":false}` |
| `GET /api/auth/status` | 200 `{"initialized":true}` or `false` |
| Any other `/api/*` | 401 `{"error":"Unauthorized"}`; with a bad token `{"error":"token is invalid or expired"}` |
| `/`, `/login/`, `/setup/` | Fixed HTML. Unknown paths give `index.html` with 200 |

There is no `/health`. JSON answers end with a line break.

**Headers on every answer:** `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: SAMEORIGIN`,
`Content-Security-Policy: frame-ancestors 'self'`. There is no `Server` header.

**Added outside the API:** `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`,
`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`.

**Page:** title `ARTEX — Autonomous Penetration Testing Console`, with a long dash; description
`Console for the LLM-driven autonomous penetration testing system`. Scripts are under `/_next/static/` with
`Cache-Control: public, max-age=31536000, immutable`. The ETag is the first 16 bytes of the content's SHA-256 in hexadecimal, in quotes, with `-gzip` added
for gzip. A build without the console answers 404 with `Frontend is not embedded in this binary`.

**SHA-256 of the image files** in the source. That a build serves them unchanged is worked out from the code. Ammit uses only the first.

| File | SHA-256 |
|---|---|
| `/logo.png` | `0df1d1e638d279eb61fd8ed9ef3b25443a622186eb9374f018ee85eb23ef9d25` |
| `/logo.svg` | `c26d3b2dfee356f6cf72ceb75c2f28c18fb8bc8cfcbb2c9f27b4b570e9929575` |
| `/logo.webp` | `1c7277dc3ecaa0de9bf0ac3f34047b257614c2dc28f5913a2b74cc6e0aa05110` |
| `/favicon.ico` | `8b567c0244f2dbee787165aea9c4ddabaaafb0fdb3b29899ac898c60a589856b` |

**In the operator's browser:** cookie `artex_token=1`; local storage `artex_token`, `artex.locale`, `artex-active-company`, `artex_chat_send_mode`.
The `artex_token` in local storage is the real login token, so never log it. It is a JWT signed with HS256, with `sub: "ARTEX"` and no issuer.

**Port 8788:** a plain `GET /` gets 400 with `此为代理服务器，不能直接发起请求`, Chinese for "this is a proxy server, requests cannot be sent to it directly".
The CDP proxy without a token answers 401 with `unauthorized: valid per-run CDP token required`.

## Files

```
data/
  traffic/_index/index.sqlite        (WAL)
  traffic/_ca/mitmproxy-ca.pem  mitmproxy-ca-cert.pem  mitmproxy-ca-cert.cer
  traffic/_blobs/sha256/<2 hex>/<hash>.bin
  traffic/_delete_staging/
  tasks/<id>/  sessions/<id>/  transcripts/*.jsonl
  spill/tasks/  spill/sessions/  evidence/  archives/tasks/
  browser-profiles/<scope>/
  exec-home/  exec-scripts/          (root Linux only)
  .delete-staging/
```

- **Data folder:** `<binary dir>/data`, `/app/data` or `/opt/artex/data`.
- **Tables in `index.sqlite`:** `exchanges`, `exchange_bodies`, `blob_refs`, `stream_messages`, `exchange_rewrites`, `raw_tcp_streams`,
  `raw_udp_datagrams`, `ex_fts`, `ex_fts_pending`.
- **Keys:** in `ARTEX_JWT_KEY_DIR`, else beside the program, readable only by the owner (0600). `jwt.key` is 32 letters and digits with no line
  break. `secret.key` is the base64 form of 32 bytes plus a line break.
- **Configuration:** `ARTEX_CONFIG`, then `./config.json`, then beside the program.
- **Skills:** 12, including `bbot-recon`, `edr-bypass-re`, `php2shell`, `scopesentry`, `patch-diff` and `codeaudit`.
- **Temporary folders:** `artex-exec-*`, `artex-finding-export-*`, `artex-skills-*`, `<tmp>/norma`.
- **Linux service,** from ARTEX's manual install guide: `/etc/systemd/system/artex.service`, `Description=ARTEX application`,
  `SyslogIdentifier=artex`, user and group `artex`, files in `/opt/artex/{artex,config.json,data,keys}`.
- **Logs:** to standard error or the system journal, and to the database table `server_logs`.

## Proxy certificate

The recording proxy creates its own certificate authority (CA), and signs a certificate for each site with it. Every install has its own key, so no
single fingerprint fits all.

| | CA certificate | Site certificate |
|---|---|---|
| Name | Subject and issuer `O=mitmproxy, CN=mitmproxy`, signed by itself | `O=mitmproxy, CN=<host>`, one alternative name (SAN) |
| Valid | From 48 h before creation to 3×365 days after it, 1097 days in all | 367 days |
| Key | RSA 2048, SHA256-RSA | The same public key as the CA |
| Other | Serial `UnixNano / 100000`, `CA:TRUE`, key usage CertSign and CRLSign | |

Extended key usages of the CA: serverAuth, clientAuth, emailProtection, timeStamping, codeSigning, msCodeCom, msSGC, nsSGC.

A site certificate with its CA's own key is a strong sign of go-mitmproxy on the network. The better-known Python mitmproxy uses the same names with a
longer validity, and also writes a `.p12` file (known from the tool itself; check it before relying on it).

ARTEX does not add its CA to the system's trusted certificates. Programs trust it through environment variables, and Chromium through the pin. If
you find it among the trusted certificates, someone added it by hand.

## Containers and firewall

- **Images:** `artex:local`, `ghcr.io/baarai/artex:<tag>`, `artex-bench:latest`, `artex-egress-guard:local`, `biniamfd/ghidra-headless-rest:1.2.1`.
- **Image settings:** starts `/app/start.sh`, ports 8787 and 8788, volumes `/app/data` and `/app/keys`, labels
  `org.opencontainers.image.title=ARTEX`, version and revision.
- **Compose services:** `artex`, `postgres`, `ghidra`, `egress-guard`. Volumes: `pgdata`, `data`, `keys`, `skills`, `ghidra-data`.
- **Names from a default checkout** (worked out from the code): `artex-artex-1`, `artex-postgres-1`, `artex_pgdata`. A local database uses `artex-pg` for both
  container and volume.
- **Egress guard,** on a Linux host. iptables chains `ARTEX-EGRESS`, `ARTEX-EGRESS-HOST`, `ARTEX-DNS`; address sets `artex_allow`, `artex_scope`; kernel log
  prefixes `ARTEX-EGRESS-monitor ` and `ARTEX-EGRESS-enforce `, each ending with a space; rule comments `artex-egress-bootstrap-deny`,
  `artex-egress-v6-deny`; network `172.31.250.0/24` with gateway `172.31.250.1`.

## PostgreSQL database

Database and user are both `artex` by default. These tables are distinctive. Require three or more together:

`exploration_nodes`, `exploration_edges`, `task_constraints`, `intercept_pending`, `target_gate_exemption_log`, `finding_traffic_bindings`,
`traffic_evidence_snapshots`, `rsi_lessons`, `coverage_ledger`, `traffic_tamper_hooks`, `llm_profile_health`, `chat_bridge_approvals`.

Other marks: `settings.key = 'auth.password_hash'`; `mcp_servers.name` with `browser` and `ScopeSentry`; values starting with `enc:v1:`; the JSON key
`__artex_enc`; advisory lock ID `7337741001`.

## Browser extension

- Name `ARTEX Traffic Capture`, version `1.0.0`, Manifest V3. It has no `key` field, so its ID is not fixed.
- Permissions `debugger`, `storage`, `tabs`, and access to `<all_urls>`.
- Files `background.js`, `popup.html`, `popup.js`. The icon shows `REC`.
- Sends `{"exchanges":[...]}` to `<serverUrl>/api/traffic/ingest` with a Bearer token.
- Keeps `serverUrl` and `token` in `chrome.storage.local`.

## Outgoing connections

| Purpose | Address |
|---|---|
| Update check, off by default, at most every 24 h | `https://api.github.com/repos/BaaRai/ARTEX/releases/latest` with `User-Agent: artex-update-check` |
| AI model | `api.anthropic.com`, `api.openai.com/v1`, Ollama on `127.0.0.1:11434/v1`, or any address |
| Search | `html.duckduckgo.com`, `api.search.brave.com`, `api.tavily.com`, `api.keenable.ai` |
| Messages and chat, optional | `api.telegram.org`, asked again and again with `getUpdates`; DingTalk, Feishu, WeCom, webhook, SMTP |
| Reconnaissance | The sites in `egress-guard/lists/base-domains.txt`, such as `crt.sh`, `rapiddns.io`, `api.hackertarget.com` |

## Source files

Paths are inside the ARTEX source at commit `16d3a3f`, unless Norma or go-mitmproxy is named. Those two libraries were read from their own published
source: go-mitmproxy v1.9.2 and Norma v0.4.13. ARTEX replaces `Autumn-27/norma` with `BaaRai/Norma v0.4.13` in `go.mod:83`.

| Topic | Source |
|---|---|
| Recording off by default | `server/manager.go:540` |
| Browser tool off by default | `db/db.go:333-340` |
| Three workers | `server/manager.go:357` |
| WebFetch User-Agent; on the direct second attempt | Norma `tool/webfetch.go:236`; `:243` |
| WebFetch refuses scripts, styles, images and fonts | Norma `tool/webfetch.go:179-185` |
| WebFetch direct second attempt | `agent/webfetch.go:27-29` |
| Recon script User-Agents | `skills/api-recon/scripts/harvest_static.py:23`, `skills/api-recon/scripts/spider_mpa.py:22` |
| `harvest_static.py`: threads; rounds; second attempt | `:145, :163, :174`; `:151`; `:167-175` |
| `spider_mpa.py`: limits; skipped files; skipped links | `:70-71`; `:23`; `:72` |
| `runtime_harvest.js`: options; headless; repeated calls | `:97`; `:100`; `:170-172` |
| Assessment label; removed on redirect | `config/task_user_agents.go:15,65`; `server/customtool.go:625-633` |
| Custom HTTP tool | `server/customtool.go:593-609` |
| First request of a task | `server/target_fingerprint.go:28-36, 230-233, 323`, called from `server/goals.go:34` |
| Service check; what starts it | `enrich/enrich.go:57-61, 104-129, 242-252`, `server/manager.go:575`; `agent/tools_insert.go:158`, `agent/worker.go:578` |
| Name lookups | `enrich/enrich.go:71-76` |
| Shared browser; CAPTCHA | `server/sharedbrowser.go:51-58, 298-338`; `server/sharedbrowser_guard.go:18-20` |
| Made-up login; junk session | `skills/api-recon/reference.md:98-101, 143`; `:59` |
| API tests | `skills/api-security/SKILL.md`: description paths `:23`, GraphQL `:25`, JWT `:31-35`, records `:53`, methods `:61`, version `:62`, query trick `:78`, repeated parameter `:80`, extra field `:81`, faked address `:100`, case `:101`, large page `:107` |
| bbot | `skills/bbot-recon/SKILL.md`: passive `:41-46`, `baddns-heavy` `:79`, active `:81`, loud `:83` |
| When a search counts as finished | `agent/discovery_gate.go:27-33` |
| When it gives up | `agent/gate_constant.go:23-24, 107-108` |
| Proxy login removed | `traffic/pace.go:34` |
| Replay header removed; size limit | `traffic/rewrite_flow.go:428-463`; `traffic/replay.go:28` |
| Passed through after an error | `traffic/traffic.go:628-676` |
| Speed limits; tool options | `egress/egress.go:55-59`; `agent/noise_profile.go:58-64` |
| Proxy environment | `egress/pace.go:20-31` |
| Container base; Debian packages | `Dockerfile:163`; `Dockerfile:171-176` |
| Planner: first checks; routes; attack steps; batch size | `agent/planner.go:494-496`; `:507`; `:517`; `:519` |
| Program options | `cmd/artex/main.go` |
| Command helper; shell link | `server/execpriv.go:30-32`; `server/execpriv_unix.go:639-647` |
| Console headers | `server/security_headers.go:15-31` |
| Proxy certificate | go-mitmproxy `cert/self_sign_ca.go` |
