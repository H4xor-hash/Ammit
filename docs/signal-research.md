# How to recognize ARTEX

ARTEX is a program in which AI agents carry out a penetration test largely on their own. This page explains the traces it leaves: first on
a server it tests, then on the computer it runs on. It is for people who want to know why a rule exists, write their own rules,
or judge an alert. You don't need it to use Ammit.

The exact strings, hashes, version numbers and source files are in the [signal reference](signal-reference.md).

## Main findings

1. **ARTEX fetches web pages under a fixed name.** Its page fetcher sends the User-Agent `norma/0.4` and is always on. One line in
   your access log is enough to notice it. ([AX-1001](detection-coverage.md#tier-1-specific-to-artex))
2. **Its reconnaissance scripts name themselves too.** Look for `spa-api-recon` in the User-Agent. ([AX-1003](detection-coverage.md#tier-1-specific-to-artex))
3. **It tries an unusual list of API paths.** The list has both the British and the American spelling of "enrolment". This still shows
   when someone changes the User-Agent. ([AX-1006](detection-coverage.md#tier-1-specific-to-artex), [AX-1007](detection-coverage.md#tier-1-specific-to-artex))
4. **One address looks like many programs.** The agent switches between curl, Python, Go programs and scanners, and by default they all
   leave from the same address. ([AX-3002](detection-coverage.md#tier-3-behaviour-over-time))
5. **The computer it runs on has clear marks.** The program contains its own module name even after the file is renamed, and its data
   folder has a recognizable layout. ([AX-5001](host-scanning.md#what-it-looks-for), [AX-5003](host-scanning.md#what-it-looks-for))

The first two are easy to change. An operator who edits those names, leaves traffic recording off and sends everything through another
address removes most of the direct evidence.

## How to read this page

Everything here describes ARTEX with its default settings, at commit `16d3a3f`. An operator can edit its prompts and scripts. Most facts were read
directly in its source code. Two kinds are less direct, and are marked wherever they appear:

- **Known from the tool itself:** general knowledge about a tool that ARTEX uses, such as nmap. ARTEX's own code does not state it.
- **Worked out from the code:** a conclusion from reading the code, not something the code states.

"Rule" names the Ammit rule that uses a signal today. "None" means no built-in rule uses it.

Several ARTEX features are off until the operator turns them on. They come up often below:

| Feature | What it does | Default |
|---|---|---|
| Recording proxy | Passes the agents' web traffic through a local proxy that stores it. ARTEX calls this traffic capture | Off |
| Noise profile | Slows requests to a chosen level: quiet, balanced or aggressive | Off |
| Shared browser | A Chromium browser that the agents use together | Off |
| Assessment label | A User-Agent that openly names the test | Off |

## Part 1: what a targeted server sees

### Names in the User-Agent

The User-Agent is the name a client gives itself, and most access logs record it. Some ARTEX parts send a name that little else uses.
Others send the ordinary default of their programming language, which proves nothing alone.

| User-Agent | Sent by | Sent by default | Rule |
|---|---|---|---|
| `norma/0.4` | The page fetcher, called WebFetch. Norma is the agent library it comes from | Yes, always | [AX-1001](detection-coverage.md#tier-1-specific-to-artex); other versions [AX-1002](detection-coverage.md#tier-1-specific-to-artex) |
| `Mozilla/5.0 (spa-api-recon)` | A script that collects a site's JavaScript | Yes | [AX-1003](detection-coverage.md#tier-1-specific-to-artex) |
| `Mozilla/5.0 (spa-api-recon spider)` | A script that follows a site's links | Yes | [AX-1003](detection-coverage.md#tier-1-specific-to-artex) |
| `ARTEX-Assessment/1.0`, optionally with ` (engagement=<ref>)` | Requests carrying the assessment label | No, set per task and site | [AX-1004](detection-coverage.md#tier-1-specific-to-artex) |
| `Go-http-client/1.1` or `/2.0` | The first request of a task (known from the tool itself), service checks and custom HTTP tools | Yes | [AX-2008](detection-coverage.md#tier-2-tools-artex-bundles), adds weight only |
| `HeadlessChrome/<ver>` | The shared browser (known from the tool itself) | No | [AX-2010](detection-coverage.md#tier-2-tools-artex-bundles), adds weight only |

The assessment label is removed when a request is redirected to another site, so the name can change partway through a chain of
redirects.

### Patterns in the requests

Each part of ARTEX asks for pages in its own way. These patterns remain when the User-Agent is changed.

| Pattern | What you would see | Rule |
|---|---|---|
| Start of a task | One GET of the target address. For some goals, then HEAD requests to `/login`, `/signup`, `/app`, `/docs`, in that order | [AX-3001](detection-coverage.md#tier-3-behaviour-over-time) |
| JavaScript collection | One page, then a burst of `.js` files with no styles or images. Some fail with 404, on names like `/<id>.<hash>.js` | [AX-3003](detection-coverage.md#tier-3-behaviour-over-time) |
| Following links | One page at a time, 0.1 s apart, at most 200 pages and four levels deep. Images, styles and logout links are skipped | None |
| Page fetcher | Single GET requests, each on a new connection, with no `Accept` or `Accept-Language` header (worked out from the code) | None. Search engines also fetch pages without their images |
| Service check | One GET for each newly found web service. Redirects are not followed | None |

The HEAD requests are sent when the goal is worded like a capture-the-flag exercise or mentions a console, or when the operator sets
`ARTEX_FINGERPRINT_PROBES=1`. If the server refuses HEAD with status 405, ARTEX sends GET instead.

The page fetcher can also ask for the same address twice within about 30 seconds, from two IP addresses. This happens when a proxy
fails and it tries again directly.

### Paths it tries

ARTEX comes with a list of 126 API paths. Many are common, such as `/swagger.json`, `/openapi.json`, `/graphiql`,
`/.well-known/jwks.json`, `/env` and `/metrics`, and every scanner tries those. These ten are unusual:

- `/api/v1/certificates/renew` and `/api/v1/certificates/replace`
- `/api/v1/enrolment`, `/api/v1/enrolments`, `/api/v1/enrollment` and `/api/v1/enrollments`
- `/api/v1/renewal-queue`
- `/api/v1/edges`, `/api/v1/peers` and `/api/v1/deployments`

[AX-1006](detection-coverage.md#tier-1-specific-to-artex) looks for several of them from one client, and [AX-1007](detection-coverage.md#tier-1-specific-to-artex) for both spellings of "enrolment".

ARTEX also has written instructions for testing APIs: changing ID numbers, guessing admin paths, and altering login tokens.
Many scanners do the same, so no ARTEX rule is based on them. They are listed under
[API tests](signal-reference.md#api-tests).

### Tools it runs

ARTEX comes with well-known security tools. Seeing one shows that somebody is running a scanner, not that it is ARTEX. All signs in
this table are known from the tool itself.

| Tool | What it is for | Sign in your logs | How reliable | Rule |
|---|---|---|---|---|
| ffuf | Guessing paths | User-Agent `Fuzz Faster U Fool v<ver>` | High | [AX-2001](detection-coverage.md#tier-2-tools-artex-bundles) |
| sqlmap | SQL injection | User-Agent `sqlmap/<ver>#stable (https://sqlmap.org)` | High | [AX-2002](detection-coverage.md#tier-2-tools-artex-bundles) |
| sqlmap | SQL injection | `AND n=n`, `ORDER BY`, `UNION ALL SELECT NULL` or `SLEEP(` in the query | High | [AX-2003](detection-coverage.md#tier-2-tools-artex-bundles) |
| nmap scripts | Checking services | User-Agent `Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)` | High | [AX-2004](detection-coverage.md#tier-2-tools-artex-bundles) |
| nmap `-sV` | Identifying services | `GET /nice%20ports%2C/Tri%6Eity.txt%2ebak`, or the paths `/nmaplowercheck<digits>` and `/evox/about` | High | [AX-2005](detection-coverage.md#tier-2-tools-artex-bundles) |
| nmap `-sV` | Identifying services | The path `/HNAP1` | High | None |
| hydra | Guessing passwords | User-Agent containing `(Hydra)` | Medium to high | [AX-2006](detection-coverage.md#tier-2-tools-artex-bundles) |
| nuclei | Known weaknesses | Callback addresses under `oast.pro/live/site/online/fun/me`. The User-Agent is usually a random browser name, so the paths its templates request say more | Medium | [AX-2007](detection-coverage.md#tier-2-tools-artex-bundles) for the addresses |
| curl, wget | Single requests | `curl/<ver>`, `Wget/<ver>` | High, but common in harmless traffic | [AX-2009](detection-coverage.md#tier-2-tools-artex-bundles), adds weight only |
| Python | Scripts | `python-requests/2.32.3`, `Python-urllib/3.12` | High, but common | [AX-2009](detection-coverage.md#tier-2-tools-artex-bundles), adds weight only |
| paramiko | SSH from Python | SSH greeting `SSH-2.0-paramiko_<ver>` | High | [AX-2011](detection-coverage.md#tier-2-tools-artex-bundles), adds weight only |
| httpx, katana | Finding services and pages | Often a random browser name | Medium to low | None |
| bbot | Reconnaissance | A browser-like name | Low | None |
| dalfox v3 | Cross-site scripting | Defaults are unknown, and signs of version 2 may not apply | Low | None |
| subfinder | Finding subdomains | Nothing: it asks other services and never contacts you | High | None |

A callback address is a web address the tester controls. If your server contacts it, the tester learns that a hidden weakness worked.

### Order and speed

ARTEX has no fixed scan sequence, because an AI model decides each step. A typical run still has a shape: a quiet start, bursts of
different requests at the same time, pauses while the model thinks (worked out from the code), then a few narrow requests to what it
found earlier. By default up to three agents work at once.

Speed says little unless the operator picks a noise profile. ARTEX then keeps to a fixed limit for each host:

| Profile | Requests a second | Requests at the same time |
|---|---|---|
| Quiet | 2 | 1 |
| Balanced | 5 | 2 |
| Aggressive | 20 | 4 |

[AX-3004](detection-coverage.md#tier-3-behaviour-over-time) looks for these steady rates. Many harmless programs also keep a steady rate, so it only adds weight. nmap, and anything else
that bypasses the recording proxy, is not slowed.

### Where the requests come from

By default everything leaves from the IP address of the ARTEX computer: page fetches, scanners and browser. That is why several
different tools from one address is a useful sign ([AX-3002](detection-coverage.md#tier-3-behaviour-over-time)).

The operator can set one proxy for outgoing traffic. No rotation between addresses and no chain of proxies was found in the code. Even with a proxy, nmap raw
scans, some checks and the page fetcher's second attempt can still leave from the real address.

ARTEX also looks up domain names. Your name server sees public resolvers such as `1.1.1.1` and `8.8.8.8` asking, not ARTEX. No rule uses
this.

### Signs of the recording proxy

These appear only when traffic recording is on. No built-in rule uses them except the last one.

- **A browser name with a Go connection.** Every program sets up an encrypted (TLS) connection in its own way, and JA3 and JA4 are short codes
  that describe it. The proxy is written in Go, so its connections look like Go even when the User-Agent says Chrome, curl or Python.
  This mismatch is the strongest sign of the proxy, but company proxies written in Go cause it as well.
- **Headers in alphabetical order.** Over HTTP/1.1 the proxy sends `Host` and `User-Agent` first, then the body-length header, then the rest
  from A to Z.
- **A `Proxy-Connection` header.** It should not reach a web server, but can over plain HTTP (worked out from the code).
- **The `X-ARTEX-Replay-Nonce` header.** ARTEX adds it when it repeats a stored request, and normally removes it before sending. It may
  slip through on very large requests (worked out from the code). ([AX-1005](detection-coverage.md#tier-1-specific-to-artex))

The proxy can change its look: after a connection error it leaves a host alone for one minute, so one address may switch between Go and
other fingerprints.

## Part 2: what a computer running ARTEX looks like

Use `ammit scan host` to check a computer and `ammit scan net` to check addresses. [Host scanning](host-scanning.md) explains both.

### The program and its processes

The best sign is inside the program file. Go programs carry the name of the project they were built from, so a renamed ARTEX still
contains `github.com/Autumn-27/artex`.

| Sign | Why it helps | Rule |
|---|---|---|
| `github.com/Autumn-27/artex` inside a program | Survives renaming, and should survive the release build (worked out from the code) | [AX-5001](host-scanning.md#what-it-looks-for) |
| Program named `artex` or `artex.exe` | The default name, easy to change | [AX-5002](host-scanning.md#what-it-looks-for), [AX-5012](host-scanning.md#what-it-looks-for) |
| Process argument `__artex-exec-drop` | A helper that starts commands with fewer rights. Only on Linux, when ARTEX runs as root. Brief, so process logs catch it best | [AX-1008](detection-coverage.md#tier-1-specific-to-artex), [AX-5011](host-scanning.md#what-it-looks-for) |
| `artex-pace:artex-pace` in a proxy address | A fixed user name and password for the recording proxy | [AX-1009](detection-coverage.md#tier-1-specific-to-artex), [AX-5011](host-scanning.md#what-it-looks-for) |
| Environment variables starting with `ARTEX_` | Settings. On Linux ARTEX hides the secret ones | [AX-5012](host-scanning.md#what-it-looks-for) |

It also starts scanners and a browser. Their [command-line options](signal-reference.md#programs-it-starts) are in the reference.

### Network ports

ARTEX listens on two ports, and by default only on its own computer. A scan from another machine therefore misses most installs.

| Port | Use | Default |
|---|---|---|
| 8787 | Web console and API | On, this computer only |
| 8788 | Recording proxy | This computer only |
| 1080 | SOCKS5 proxy, for programs that don't use a web proxy | Off |
| 1081 | Proxy for connections redirected to it by Linux | Off |

A port number alone proves little. The answers do more: the console's page title is
`ARTEX — Autonomous Penetration Testing Console` ([AX-5013](host-scanning.md#what-it-looks-for)), and `/api/health` answers `{"ok":true}`. [AX-5014](host-scanning.md#what-it-looks-for) compares several such
answers. On port 8788, the reply to a direct request identifies go-mitmproxy, the Go library behind the recording proxy, and not ARTEX
itself ([AX-5015](host-scanning.md#what-it-looks-for)). All answers are under [console and API](signal-reference.md#console-and-api).

### Files

ARTEX keeps its work in a `data` folder, usually beside the program, in `/app/data` or in `/opt/artex/data`.

| Sign | Rule |
|---|---|
| `traffic/_ca/mitmproxy-ca.pem` together with `traffic/_index/index.sqlite` in the data folder: the recording proxy's certificate and its traffic index | [AX-5003](host-scanning.md#what-it-looks-for) |
| `config.json` with the settings `database`, `skill_dir` and `task_user_agents` | [AX-5005](host-scanning.md#what-it-looks-for) |
| A folder of skills, the written instructions for the agents, such as `bbot-recon`, `php2shell` and `scopesentry` | [AX-5006](host-scanning.md#what-it-looks-for) |
| `jwt.key` and `secret.key` side by side | [AX-5007](host-scanning.md#what-it-looks-for) |
| Temporary folders starting with `artex-exec-`, `artex-finding-export-` or `artex-skills-` | [AX-5008](host-scanning.md#what-it-looks-for) |
| The Linux service `artex.service` | [AX-5009](host-scanning.md#what-it-looks-for) |

The proxy's certificate calls itself `mitmproxy`, a name other software uses too. It points to ARTEX only when it sits in the
`traffic/_ca` folder. ARTEX writes no log file by default.

### Containers and firewall

ARTEX is often run with Docker. Its image carries an OCI label, a standard note about what an image contains, and this one says
`org.opencontainers.image.title=ARTEX`.

| Sign | Rule |
|---|---|
| The label above | [AX-5016](host-scanning.md#what-it-looks-for) |
| Images such as `ghcr.io/baarai/artex:<tag>` or `artex:local` | [AX-5017](host-scanning.md#what-it-looks-for) |
| Containers and storage such as `artex-pg`, `artex-artex-1` (worked out from the code) | [AX-5018](host-scanning.md#what-it-looks-for) |
| Linux firewall chains `ARTEX-EGRESS`, `ARTEX-EGRESS-HOST` and `ARTEX-DNS`, from an optional guard that limits outgoing traffic | [AX-5019](host-scanning.md#what-it-looks-for) |

On macOS and Windows, containers run inside a virtual machine, so their processes and files are visible only by asking Docker.

ARTEX also uses a PostgreSQL database, named `artex` by default. No rule looks into databases; the
[table names](signal-reference.md#postgresql-database) are in the reference.

### Browser extension

An optional extension called `ARTEX Traffic Capture` sends browser traffic to ARTEX. It has no fixed ID, so only its name identifies it
([AX-5010](host-scanning.md#what-it-looks-for)). It stores a working login token, so report that the token exists and never its value.

### Outgoing connections

ARTEX contacts an AI service such as `api.anthropic.com` or `api.openai.com`, search services, and public reconnaissance sources such
as `crt.sh`. The optional update check sends the User-Agent `artex-update-check` to GitHub, at most once a day.

Many computers contact AI services. It becomes interesting when the same computer also sends scan traffic. No built-in rule uses outgoing
connections. The [full list](signal-reference.md#outgoing-connections) is in the reference.

## Part 3: reliability and gaps

### Weight of each kind of evidence

| Evidence | Weight |
|---|---|
| `norma/0.4`, `spa-api-recon`, `ARTEX-Assessment/1.0` or `X-ARTEX-Replay-Nonce` | Strong alone |
| The signs of the recording proxy, except the replay header | Medium |
| Several tools from one address in a short time | Medium |
| A steady 2, 5 or 20 requests a second | Low. Use it only beside something else |
| A port number, user ID 10001, a certificate named `mitmproxy`, or a single security tool | Low |

### What can be missed

- An operator can change every User-Agent, replace the path list and use another address.
- A console that listens only on its own computer can't be seen from the network.
- A renamed copy of the project can change titles, logos, ports and names. The module name, database tables and `traffic/_ca` layout take
  more work to change.
- Passive reconnaissance asks other services and never touches your server.
- When ARTEX meets a CAPTCHA it asks a person to solve it. A solved CAPTCHA does not mean the visitor is human.

### Open questions

Reading the code did not settle these:

- Which headers the page fetcher sends exactly, and whether it uses HTTP/2 when it connects directly.
- The JA3 and JA4 codes for each kind of program behind the recording proxy.
- Whether `Proxy-Connection`, an added Go User-Agent and the replay header really reach a target.
- Which scanners written in Go use the proxy settings that ARTEX gives them.
- Whether a finished build serves the logo and icon files unchanged, so that their hashes match.
- Whether the tool signs known from the tools themselves fit the exact versions that ARTEX installs.
