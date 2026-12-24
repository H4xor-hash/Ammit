# Privacy

Ammit collects no usage data. There is no telemetry, no crash report, no update check
and no licence check.

## Connections

| When | To |
|---|---|
| `replay`, `init`, `check-config`, `rules`, `version` | Nothing |
| `run` with the default settings | Nothing |
| `run` with `notify` or `response.webhooks` | The addresses you configured |
| `scan host`, or `scan.host_every` | Ports 8787 and 8788 of the same computer, and the engine that Docker or Podman is set to use |
| `scan net`, or a net scan through the API | The addresses you named |

If the standard proxy variables such as `HTTPS_PROXY` are set, webhooks go through that proxy.

It accepts connections only when you switch on `api.enabled` or a source with `listen`.

## Stored data

Without `state_dir`, nothing. With it, that folder holds alerts, blocks, the audit trail, reading positions and
the API token. The files are readable only by the user the program runs as. The newest 10,000 alerts and blocks are
kept. Older ones stay in the files until they are next tidied, at a start or after 25,000 changes. The audit trail file is never
shortened by the program.

## Alert contents

The client address and up to five sample requests for each rule, with address, host name, path,
query and User-Agent as logged, each cut at 1,024 bytes. These can be personal data, or hold secrets that a visitor put in a link. Protect alerts as you protect the
logs. The values of `Cookie` and `Authorization` headers are discarded as a log is read. Command lines from
process logs are checked in memory, and only the program's name is kept.
