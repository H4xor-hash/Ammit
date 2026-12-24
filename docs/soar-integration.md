# Integration

Use the first row that applies.

| Environment | Method |
|---|---|
| A SOAR or anything that accepts webhooks | [Webhooks](#webhooks) |
| A SIEM that accepts syslog | [Syslog](#syslog), CEF by default |
| A log shipper or agent on the computer | [Files and pipes](#files-and-pipes) |
| A script that polls for alerts | The [REST API](api.md) |
| A SIEM with its own rules | [Detection content](detection-content.md), without the program |

Notes for single products are in [integrations](../integrations/README.md).

## Webhooks

```yaml
version: 1
sources: [{name: web, path: /var/log/nginx/access.log}]
notify:
  min_attribution: artex-likely
  webhooks:
    - name: soar
      url: https://soar.example/hooks/ammit
      format: json
      secret: env:AMMIT_HOOK_SECRET
```

`ammit run -c ammit.yaml` then sends a POST request as soon as an alert is raised, and again with the same
`id` when more rules match the same client. Use the `id` to update your case instead of opening a second one.

| Header | Holds |
|---|---|
| `X-Ammit-Event` | `alert`, `scan` or `action` |
| `X-Ammit-Delivery` | A new value for each attempt |
| `X-Ammit-Signature` | Time and signature, when `secret` is set |

An answer of 2xx means received. After 429, 5xx or no answer it tries again, up to six times over about half a
minute. Other answers are not repeated. Alerts that wait when the program stops get ten more seconds; what is
still undelivered then is lost, but remains in the API and in `state_dir`.

For a receiver that expects a fixed key, set `header: X-Api-Key` and `header_value: env:NAME`.

### Check the signature

The signature header looks like `t=1798020000,v1=5f3a...`. The second part is an HMAC-SHA256, with your secret as
the key, of the time, a dot and the body. In Python:

```python
import hashlib, hmac, time

def is_genuine(secret: str, header: str, body: bytes) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    wanted = hmac.new(secret.encode(), parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(wanted, parts["v1"]) and abs(time.time() - int(parts["t"])) < 300
```

[integrations/generic/receiver.py](../integrations/generic/receiver.py) is a complete receiver to start from.

## Syslog

```yaml
version: 1
sources: [{name: web, path: /var/log/nginx/access.log}]
notify:
  syslog:
    - name: siem
      address: tls://siem.example:6514
      format: cef
```

Addresses can start with `udp://`, `tcp://` or `tls://`. Messages follow RFC 5424. Prefer `tcp` or `tls`: over
`udp` messages can be lost, and an alert over 8,000 bytes is sent without its sample records.

## Files and pipes

`ammit run` and `ammit replay` write alerts to standard output. With a JSON format that is one line for each
alert, which every log shipper can read:

```sh
ammit run -o ecs /var/log/nginx/access.log >> /var/log/ammit/alerts.ndjson
```

To check once a day instead of continuously:

```sh
ammit replay -q -o ecs /var/log/nginx/access.log.1 >> /var/log/ammit/alerts.ndjson
```

Reading the same log twice gives the same alert `id`, so use it to remove duplicates.

## Formats

| Format | Use it for |
|---|---|
| `json` | SOAR tools and your own scripts |
| `ecs` | Elastic, and tools that read Elastic Common Schema 8.17. The id is `event.id` |
| `ocsf` | Tools that read OCSF 1.5 Detection Finding, class 2004. The id is `finding_info.uid` |
| `cef` | Syslog-based SIEMs. The id is `externalId` |

### Fields in the `json` format

| Field | Meaning |
|---|---|
| `id` | Stable identifier, made from the client address and the start of the session |
| `src_ip` | Client address. Missing when the alert is about a computer |
| `host` | Computer name, for alerts from process logs |
| `attribution` | `artex-confirmed`, `artex-likely` or `automated-tooling` |
| `score` | 1 to 100, the sum of the matched rules' scores, capped |
| `severity`, `confidence` | The highest among the matched rules |
| `first_seen`, `last_seen` | First and last matching record, UTC |
| `events` | Number of matching records |
| `rules` | Each matched rule with its ATT&CK techniques and up to five sample records |

A webhook with the event `scan` carries a scan report instead: `verdict`, `findings` and `checks`, as described in
[host scanning](host-scanning.md).

Sample records come from whoever sent the request. Treat them as untrusted text when you show them.
