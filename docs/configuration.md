# Configuration

Every setting is optional, and `ammit replay access.log` works with no config at all. Run
`ammit init` for a commented starting file and `ammit check-config FILE` after each edit. A
misspelled setting is an error, so a typo cannot silently switch something off.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `version` | `1` | Config format version |
| `sources` | none | Logs to read when you name no file on the command line |
| `sources[].name` | required | Label shown in alerts |
| `sources[].enabled` | `true` | Set `false` to skip the source |
| `sources[].path` | this or `listen` | Log file, plain or gzip. `run` needs a plain file |
| `sources[].listen` | none | Receive the log by syslog instead, for example `udp://127.0.0.1:5514`. Only for `run` |
| `sources[].allow_from` | this computer | Who may send to `listen`, as addresses or CIDR ranges |
| `sources[].format` | `auto` | See the formats below |
| `sources[].fields` | none | Field mapping for format `json` |
| `trusted_proxies` | none | Your own proxies, as addresses or CIDR ranges |
| `detection.min_score` | `50` | Score at which a client becomes an alert, 1 to 100 |
| `detection.session_gap` | `30m` | Quiet time that starts a new session for a client |
| `detection.disabled_rules` | none | Rule IDs to switch off |
| `detection.ignore_sources` | none | Clients never to report, as addresses or CIDR ranges |
| `detection.rules_dir` | none | Folder with your own rule files |
| `output.format` | `text` | `text`, `json`, `ocsf`, `ecs` or `cef` |

Options on the command line win over the file: `-o` for the output format and, with `replay`, `-min-score` for the
threshold. `replay -f` sets the format of files named on the command line.

### Settings for `ammit run`

| Setting | Default | Meaning |
|---|---|---|
| `state_dir` | none | Folder for alerts, the audit trail and reading positions. Without it they are lost at a restart |
| `api.enabled` | `false` | Serve the [REST API](api.md) |
| `api.listen` | `127.0.0.1:8750` | Address and port |
| `api.token` | made in `state_dir` | `env:NAME` or `file:/path`, at least 16 characters |
| `api.tls_cert`, `api.tls_key` | none | Certificate and key files for HTTPS |
| `api.scan_targets` | none | Addresses that may be scanned through the API |
| `notify.min_attribution` | `automated-tooling` | Least certain level to send |
| `notify.webhooks[]` | none | `name`, `url`, `format`, `secret`, `header`, `header_value`. See [integration](soar-integration.md) |
| `notify.syslog[]` | none | `name`, `address`, `format` |
| `scan.host_every` | never | Repeat the [host scan](host-scanning.md), at least `10m` apart |
| `response.*` | off | See [response actions](response-actions.md) |

Secrets do not belong in this file. Name where they are with `env:NAME` or `file:/path`.

## Log formats

| Format | Reads |
|---|---|
| `auto` | Any format below except `json`, decided from the first readable line of each file |
| `combined` | nginx and Apache common and combined logs, with or without a leading virtual host |
| `caddy` | Caddy JSON access logs |
| `traefik` | Traefik JSON access logs |
| `cloudflare` | Cloudflare Logpush HTTP request logs |
| `aws-waf` | AWS WAF logs |
| `zeek` | Zeek `http.log`, `ssh.log` and `ssl.log`, tab-separated or JSON |
| `suricata` | Suricata `eve.json`: its `http`, `ssh` and `tls` events |
| `auditd` | Linux audit log: started programs (`EXECVE`) |
| `sysmon` | Sysmon process creation (event 1) as JSON, from Winlogbeat or with Sysmon's own field names |
| `osquery` | osquery differential results with a `cmdline` column |
| `json` | Any other JSON log with one object per line, using your field mapping |

Most rules need the User-Agent. Traefik drops request headers unless you keep them, so set
`accessLog.format: json` and `accessLog.fields.headers.names.User-Agent: keep`. For Cloudflare, include
`ClientRequestUserAgent` in the Logpush job.

Rule AX-1005 needs all request headers. Caddy and AWS WAF log them already. The values of `Cookie` and
`Authorization` headers are discarded as the log is read.

### Network sensors

Zeek and Suricata see web requests only where traffic is not encrypted, so place them behind the point where
TLS ends. For the SSH rule, point a source at Zeek's `ssh.log`, or use Suricata's `eve.json` with `ssh` events on.
Records of other kinds are skipped.

### Process logs

`auditd`, `sysmon` and `osquery` show programs started on a computer. They are for computers that might run
ARTEX, not for web servers under attack. An alert from them names the computer instead of a client address. It
gives the program's name but never its arguments, which can hold passwords.

- **auditd** needs a rule that records program starts, for example `-a always,exit -F arch=b64 -S execve`. Set
  `name_format` in `auditd.conf` to have the computer's name in each record. Without it the name is `localhost`.
- **osquery** needs a scheduled query with `cmdline`, for example on `process_events`. Snapshot results are not
  read.

### Your own JSON format

Put the Ammit field on the left and the place it sits in your log on the right. Dots go into nested
objects.

```yaml
version: 1
sources:
  - name: my-app
    path: /var/log/app/requests.json
    format: json
    fields:
      src_ip: client.ip
      uri: http.path
      time: timestamp
      user_agent: http.user_agent
```

For web logs `src_ip` and `uri` are required. For process logs map `computer` and `command_line` instead. The others are `time`, `host`, `method`, `query`, `protocol`, `status`,
`bytes`, `referer`, `user_agent`, `headers`, `ja3` and `ja4`. Times can be RFC 3339 text or Unix time in
seconds, milliseconds, microseconds or nanoseconds. Without `time`, all of a client's requests count as
one session.

## Logs sent by syslog

Web servers can send their log over the network instead of writing a file Ammit can read:

```yaml
version: 1
sources:
  - name: edge
    listen: udp://0.0.0.0:5514
    allow_from: [192.0.2.0/24]
```

In nginx that is `access_log syslog:server=192.0.2.5:5514 combined;`. Syslog has no password, and the sender address of UDP can
be faked, so use it on networks you trust. `tcp://` works too. There is no TLS for incoming syslog.

## Behind a proxy or load balancer

If your web server sits behind a proxy, the logged address is the proxy's. List the proxy and
Ammit takes the client from `X-Forwarded-For`:

```yaml
version: 1
trusted_proxies: [10.0.0.5, 10.0.0.6]
```

The log must contain that header. JSON logs that keep request headers have it. For nginx, add
`"$http_x_forwarded_for"` as the last field of the combined format. Only list proxies you run: a client
can put anything in the header, and it is believed only when it comes from a listed address. List the single
addresses of the proxies, not your whole network. Every computer in a listed range can pretend to be any client, and with
[blocking](response-actions.md) switched on it could get that address blocked.
