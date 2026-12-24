# Development

Run all checks:

```sh
make check
```

This runs the formatter check, `go vet`, all tests, the private-data check and, where `python3` is installed, the
detection content and [lab](lab.md) tests. CI runs the same.

## Code layout

```text
log line -> internal/parse -> event.Event -> internal/detect -> alert.Alert -> internal/output
```

- `internal/parse` turns a line into an `event.Event`. JSON formats are field mappings in `json.go`.
- `internal/detect` tests each event against the rules and groups the hits by client address.
- `internal/output` writes alerts.
- `internal/daemon` is `ammit run`. It uses `internal/ingest` to follow logs, `internal/store` to keep alerts,
  `internal/notify` to send them, `internal/respond` to block and `internal/api` for the REST API.
- `internal/hostscan` looks for ARTEX installs, using the indicators in `rules/host/host.yaml`.
- `cmd/ammit` is the command line.

The Go module is named `ammit`. To use its packages from another module, change the name in
`go.mod` and in the imports to the address of your repository.

Git ignores logs, captures and keys, so that real ones are not committed by accident. Only `.log` files in `testdata/` are
kept. Use only synthetic data there.

## Adding a rule

Rules are YAML in `rules/indicators/` and are built into the program. You can also try one without
rebuilding by putting it in a folder named by `detection.rules_dir`.

```yaml
rules:
  - id: MY-0001
    title: Example scanner
    description: What it is and why it matters.
    tier: 2
    attribution: automated-tooling
    score: 60
    severity: medium
    confidence: high
    match:
      - {field: user_agent, op: prefix, values: ["example-scanner/"]}
    basis: general-knowledge
    false_positives: Your own testing.
```

- All conditions under `match` must hold. Any one of a condition's `values` is enough.
- Fields: `user_agent`, `path`, `query`, `uri`, `method`, `host`, `referer`, `ja3`, `ja4`, `ssh_client`, `command_line`,
  `header:<lower-case-name>`, and `any`. `path` and `query` are percent-decoded, and `path` is
  also tidied: `//a/./b/` becomes `/a/b`. `uri` is as logged.
- `equals` ignores case for `path`, and nowhere else.
- Operators: `equals`, `prefix`, `contains`, `regex` (Go syntax), `exists`. Add `negate: true` to invert.
- `aggregate` makes a rule wait for several requests from one client. See AX-1006 and AX-1007.
- `behaviour` replaces `match` for what a client does over time. See `rules/indicators/tier3-behaviour.yaml`.
- A score under 50 cannot raise an alert alone. Use a low one for anything legitimate software sends.

A built-in rule also needs a case in `internal/detect/detect_test.go` and a row in
[detection-coverage.md](detection-coverage.md). Tests fail without them.
Then run `make content` to update the [files for other tools](detection-content.md).
