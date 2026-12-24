<p align="center">
  <img src="docs/assets/ammit-banner.jpg" alt="Ammit: golden scales weighing a glowing heart against a feather" width="100%">
</p>

# Ammit

[![Build](https://img.shields.io/github/actions/workflow/status/H4xor-hash/Ammit/ci.yml?branch=main&label=build)](https://github.com/H4xor-hash/Ammit/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/H4xor-hash/Ammit)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/H4xor-hash/Ammit)](go.mod)
[![Version](https://img.shields.io/github/v/release/H4xor-hash/Ammit?include_prereleases&label=version)](https://github.com/H4xor-hash/Ammit/releases)

Ammit finds signs of [ARTEX](https://github.com/BaaRai/ARTEX), an autonomous pentest platform, in
the logs you already have and on your own computers. It is a single program with no database, no account and no telemetry.

**Status: under development.** Expect changes between versions.

## The name

In ancient Egyptian belief, the heart of the dead was weighed against the feather of Maat, the goddess of truth. Ammit, the
"Devourer of the Dead", waited beside the scales and ate the hearts that failed. The program likewise weighs the evidence in your
traffic and flags what is guilty. Blocking is a separate step and is off by default.

## Quick start

Building Ammit requires [Go](https://go.dev/dl/) 1.25 or newer.

```sh
git clone https://github.com/H4xor-hash/Ammit.git
cd Ammit
make build
./bin/ammit replay testdata/attack/combined.log
```

This checks the sample log and prints three alerts. The first looks like this:

```text
[HIGH] ARTEX activity from 192.0.2.10
  attribution artex-confirmed, score 100, confidence high, 5 matching requests
  from 2026-12-23T10:00:00Z to 2026-12-23T10:03:00Z
  AX-1001  ARTEX WebFetch User-Agent (2)
           e.g. GET /  UA: norma/0.4
```

To check your own log, pass its path. The format is detected automatically, and `.gz` files can be read directly:

```sh
./bin/ammit replay /var/log/nginx/access.log
```

No alerts means nothing matched. It does not prove ARTEX was absent; see
[limitations](docs/limitations.md).

To keep watching the log and get alerts as they happen, use `run` instead of `replay`:

```sh
./bin/ammit run /var/log/nginx/access.log
```

## Scanning computers

```sh
./bin/ammit scan host
```

This looks at processes, containers, browser extensions, local ports and files. It only reads, and never
shows a secret. To look for ARTEX consoles on your network, name the addresses:

```sh
./bin/ammit scan net 192.0.2.0/28
```

[Host scanning](docs/host-scanning.md) explains the verdicts and what each check covers.

## Reading an alert

Each alert is about one client address. The attribution level tells you how far the evidence goes:

| Level | Meaning | What to do first |
|---|---|---|
| `artex-confirmed` | The client sent something only ARTEX or its own parts send by default | Check whether it is an authorized test, then treat it as an active one |
| `artex-likely` | The pattern fits ARTEX, but another tool could produce it | Look at the sample requests |
| `automated-tooling` | A scanner or attack tool. Nothing points to ARTEX in particular | Handle it like any other scan |

## Supported logs

- **Web:** nginx and Apache (common and combined), Caddy, Traefik, Cloudflare and AWS WAF
- **Network sensors:** Zeek and Suricata
- **Started programs:** Linux audit log, Sysmon and osquery
- **Other JSON logs,** with a field mapping

Details are in [configuration](docs/configuration.md).

## Integration

This config watches a log, sends alerts to a webhook and serves a REST API:

```yaml
version: 1
state_dir: /var/lib/ammit
sources:
  - name: web
    path: /var/log/nginx/access.log
notify:
  webhooks:
    - name: soar
      url: https://soar.example/hooks/ammit
      secret: env:AMMIT_HOOK_SECRET
api:
  enabled: true
```

```sh
./bin/ammit run -c ammit.yaml
```

Alerts also go to syslog, files and pipes, as JSON, ECS, OCSF or CEF. [Integration](docs/soar-integration.md) compares the options, and
[integrations](integrations/README.md) has notes for Wazuh, Elastic, TheHive, Shuffle, Splunk, Sentinel and XSOAR.

Ammit can also block addresses for a limited time. Blocking is off by default and starts as a dry run. See
[response actions](docs/response-actions.md).

## Using the rules without Ammit

The same detections come as Sigma, Suricata, YARA and STIX files in `rules/`. See
[detection content](docs/detection-content.md).

## Privacy

Ammit collects no usage data and does not check for updates. It connects only to the addresses you configure or name,
and for `scan host` to this computer and its container engine. Alerts contain sample requests from your logs, so protect
them as you protect the logs. [Privacy](docs/privacy.md) lists every connection and file.

## Documentation

- [Getting started](docs/getting-started.md): install, first run, first config file
- [Configuration](docs/configuration.md): every setting and log format
- [Detection coverage](docs/detection-coverage.md): every rule, its score and its confidence
- [Host scanning](docs/host-scanning.md): finding ARTEX on computers and networks
- [Detection content](docs/detection-content.md): the rules for Sigma, Suricata, YARA and STIX
- [Limitations](docs/limitations.md): what Ammit does not detect
- [False positives](docs/false-positives.md): measure and reduce them on your own logs
- [Integration](docs/soar-integration.md): connecting a SIEM or SOAR
- [REST API](docs/api.md): reading alerts and starting actions from other tools
- [Response actions](docs/response-actions.md): blocking and its safeguards
- [Running it as a service](deploy/README.md): Linux, macOS, Windows, containers, Kubernetes
- [Privacy](docs/privacy.md): connections, stored files and alert contents
- [How to recognize ARTEX](docs/signal-research.md): the traces it leaves and the rules that use them
- [Signal reference](docs/signal-reference.md): exact strings, hashes and source files
- [Lab](docs/lab.md): test traffic for the rules
- [Architecture](docs/architecture.md): internal design
- [Development](docs/development.md): building, testing, adding a rule

## Contributing

Report bugs and false positives as [issues](https://github.com/H4xor-hash/Ammit/issues). [Contributing](CONTRIBUTING.md) covers new rules and pull requests,
[security policy](SECURITY.md) explains how to report a vulnerability, and the [changelog](CHANGELOG.md) lists changes.

## Licence

Copyright 2026 Nima H4X0R. Licensed under [Apache-2.0](LICENSE). Nothing in this repository is copied from ARTEX.
