# REST API

`ammit run` can serve a small REST API, so that other tools can read alerts and act on them. The exact
description is [api/openapi.yaml](../api/openapi.yaml), which most tools can import. A running program also
serves it.

## Enable the API

```yaml
version: 1
state_dir: /var/lib/ammit
api:
  enabled: true
```

The API listens on `127.0.0.1:8750`. On the first start the program makes a token and stores it in
`/var/lib/ammit/api-token`, readable only by its own user. Send it with each request:

```sh
curl -H "Authorization: Bearer $(cat /var/lib/ammit/api-token)" http://127.0.0.1:8750/api/v1/alerts
```

To use your own token, set `api.token` to `env:NAME` or `file:/path`. It needs at least 16 characters.

To reach the API from other computers, set `api.listen` to an outside address together with `tls_cert` and
`tls_key`. Without TLS the token crosses the network in the clear, and the program warns about it.

## Requests

| Request | Does |
|---|---|
| `GET /api/v1/health` | Says that the program runs. Needs no token |
| `GET /api/v1/status` | Version, sources and counters |
| `GET /api/v1/alerts` | Lists alerts, newest first. Filters: `limit`, `since`, `min_attribution`, `src_ip`, `acknowledged` |
| `GET /api/v1/alerts/{id}` | One alert |
| `POST /api/v1/alerts/{id}/ack` | Marks an alert as seen. Optional body: `{"by": "...", "note": "..."}` |
| `POST /api/v1/events` | Checks log lines sent as the body. Options: `format`, `source` |
| `GET /api/v1/rules` | Every built-in rule and host sign |
| `GET /api/v1/scans` | Recent scans |
| `POST /api/v1/scans` | Starts a scan: `{"kind": "host"}` or `{"kind": "net", "targets": ["192.0.2.10"]}` |
| `GET /api/v1/scans/{id}` | One scan with its reports |
| `GET /api/v1/actions` | Blocks. Filter: `state` |
| `POST /api/v1/actions` | Blocks an address: `{"ip": "192.0.2.10", "duration": "30m"}` |
| `POST /api/v1/actions/{id}/revert` | Ends a block early |
| `GET /api/v1/audit` | What was done, by whom and when |
| `GET /api/v1/openapi.yaml` | The OpenAPI document |

Errors come as `{"error": "..."}` with a matching HTTP status. A misspelled key in a request body is an error.

## Examples

List unacknowledged alerts that point to ARTEX:

```sh
curl -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8750/api/v1/alerts?min_attribution=artex-likely&acknowledged=false'
```

Check a log file on a computer without Ammit:

```sh
curl -H "Authorization: Bearer $TOKEN" --data-binary @access.log \
  'http://127.0.0.1:8750/api/v1/events?source=web2'
```

## Limits

- **Scans through the API** reach only addresses listed in `api.scan_targets`, which is empty by default. A
  leaked token can then not be used to probe your network.
- **Blocks** follow the rules in [response actions](response-actions.md): off by default, dry run first.
- One token has all rights. There are no separate users, so the audit trail says `api`, plus the name a caller
  puts in `by` when acknowledging.
- A request body can hold 10 MB of log lines. Send larger logs in parts, or use `ammit replay`.
