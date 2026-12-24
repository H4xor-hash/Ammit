# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-24

First release.

- `ammit replay` checks access logs: nginx, Apache, Caddy, Traefik, Cloudflare, AWS WAF and custom JSON.
- Nine rules for ARTEX itself, eleven for the tools it bundles and four for behaviour over time.
- Alerts as text, JSON, OCSF and ECS.
- `ammit scan host` looks for ARTEX in processes, files, containers, browser extensions and local ports.
- `ammit scan net` finds ARTEX consoles at the addresses you name.
- The rules as Sigma, Suricata, YARA and STIX files, and as JSON with `ammit rules -o json`.
- `tools/import_artex_wordlist.py` makes a local rule from an ARTEX checkout you have.
- A loopback lab in `lab/` that creates test traffic.
- Zeek, Suricata, Linux audit, Sysmon and osquery logs, with rules for started programs and SSH clients.
- `ammit run` watches logs, survives log rotation and restarts, and receives logs by syslog.
- `ammit replay -stats` counts the clients each rule matches, to measure false positives.
- REST API with a token, described in `api/openapi.yaml`.
- Signed webhooks and syslog output, and the CEF format.
- Blocking of client addresses: off by default, dry run first, always for a limited time.
- Files for systemd, Docker, Kubernetes, launchd and Windows, and notes for seven SIEM and SOAR products.
- `init`, `check-config`, `rules` and `version` commands.

[Unreleased]: https://github.com/H4xor-hash/Ammit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/H4xor-hash/Ammit/releases/tag/v0.1.0
